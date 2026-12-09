'use strict';
// The witness's native reading module (shared/assurance/witness/native;
// the specification's draft 3, §3b): the committed bytes are the pinned
// build's. HASHES.json names the toolchain, the one command, the two
// modules at their go.sum hashes, and the SHA-256 of the module and of
// the runtime script; the files hash to what it says; the module imports
// only what the Go runtime script offers, under the one import module
// Go uses, and exports what that runtime drives; the runtime script is
// the Go Authors' and nothing else; the Go source of the reading reads no
// file, network, clock or environment and uses syscall/js only in the one
// browser entry; the vendored modules are exactly the two pinned ones; and,
// where the pinned toolchain can be had, a rebuild in a clean temporary
// directory reproduces the committed bytes exactly (the reader's acceptance
// gate: reproducibility demonstrated, not assumed). Nothing here runs the
// module over evidence; that is the reading's own test.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');

const NATIVE = path.join(__dirname, '..', 'witness', 'native');
const ROOT = path.join(__dirname, '..', '..', '..');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hashes = JSON.parse(fs.readFileSync(path.join(NATIVE, 'HASHES.json'), 'utf8'));
const wasm = fs.readFileSync(path.join(NATIVE, 'verify.wasm'));
const runtime = fs.readFileSync(path.join(NATIVE, 'wasm_exec.js'), 'utf8');

// The runtime script, loaded in a bare context so its globals stay there.
function loadRuntime() {
  const sandbox = { TextEncoder, TextDecoder, crypto: globalThis.crypto, performance, console, setTimeout, clearTimeout };
  vm.createContext(sandbox);
  vm.runInContext(runtime, sandbox, { filename: 'wasm_exec.js' });
  return sandbox;
}

describe('the native reading module: the committed bytes are the pinned build\'s', () => {
  it('HASHES.json names the pinned toolchain, the one build command and the two modules at their go.sum hashes', () => {
    assert.equal(hashes.toolchain, 'go1.27.3');
    assert.match(hashes.command, /^GOOS=js GOARCH=wasm GOTOOLCHAIN=go1\.27\.3 GOFLAGS=-mod=vendor CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o verify\.wasm \.$/);
    const sum = fs.readFileSync(path.join(NATIVE, 'go', 'go.sum'), 'utf8').trim().split('\n').filter((l) => !/\/go\.mod /.test(l)).map((l) => l.split(/\s+/));
    assert.deepEqual(hashes.modules, sum.map(([module, version, hash]) => ({ module, version, hash })));
    assert.deepEqual(hashes.modules.map((m) => m.module).sort(), ['github.com/digitorus/pkcs7', 'github.com/digitorus/timestamp']);
    for (const m of hashes.modules) assert.match(m.version, /^v0\.0\.0-20260914[0-9]{6}-[0-9a-f]{12}$/, 'pinned by pseudo-version');
    const mod = fs.readFileSync(path.join(NATIVE, 'go', 'go.mod'), 'utf8');
    assert.match(mod, /^toolchain go1\.27\.3$/m, 'go.mod names the toolchain (go1.27.3 since 31 Oct: GO-2026-6809)');
    assert.match(mod, /^go 1\.27$/m);
  });

  it('the module and the runtime script hash to what HASHES.json says, byte for byte', () => {
    assert.equal(wasm.length, hashes.module.bytes);
    assert.equal(sha256(wasm), hashes.module.sha256);
    assert.equal(Buffer.byteLength(runtime), hashes.runtime.bytes);
    assert.equal(sha256(runtime), hashes.runtime.sha256);
  });

  it('the runtime script is the Go Authors\' wasm_exec.js and nothing else', () => {
    assert.match(runtime, /^\/\/ Copyright 20\d\d The Go Authors\. All rights reserved\.\n\/\/ Use of this source code is governed by a BSD-style\n\/\/ license that can be found in the LICENSE file\./);
    assert.ok(/globalThis\.Go = class/.test(runtime) || /class Go \{/.test(runtime), 'it defines the Go class');
    assert.ok(!/fetch\(|XMLHttpRequest|WebSocket/.test(runtime), 'it opens no connection of its own');
  });

  it('the module is a WebAssembly module whose every import is one the runtime script offers, all under Go\'s one import module, and whose exports are the ones the runtime drives', () => {
    const m = new WebAssembly.Module(wasm);
    const imports = WebAssembly.Module.imports(m);
    assert.ok(imports.length > 0);
    assert.deepEqual([...new Set(imports.map((i) => i.module))], ['gojs'], 'one import module, gojs');
    const { Go } = loadRuntime();
    const offered = new Go().importObject;
    for (const i of imports) assert.ok(offered[i.module] && typeof offered[i.module][i.name] === 'function', `${i.module}.${i.name} is offered by the runtime`);
    const exported = WebAssembly.Module.exports(m).map((e) => e.name).sort();
    assert.deepEqual(exported, ['getsp', 'mem', 'resume', 'run']);
  });

  it('the Go source of the reading reads no file, network, clock or environment, and syscall/js appears only in the browser entry', () => {
    const readingDir = path.join(NATIVE, 'go', 'reading');
    const sources = fs.readdirSync(readingDir).filter((f) => f.endsWith('.go')).map((f) => fs.readFileSync(path.join(readingDir, f), 'utf8'));
    assert.ok(sources.length >= 1);
    for (const src of sources) {
      for (const forbidden of ['"os"', '"os/exec"', '"net"', '"net/http"', '"syscall/js"', '"io/ioutil"', '"log"']) assert.ok(!src.includes(forbidden), `the reading does not import ${forbidden}`);
      assert.ok(!/time\.Now\(/.test(src), 'the reading reads no clock');
      assert.ok(!/os\.Getenv|os\.ReadFile|os\.Open/.test(src), 'the reading reads no environment or file');
    }
    const entry = fs.readFileSync(path.join(NATIVE, 'go', 'main_wasm.go'), 'utf8');
    assert.match(entry, /^\/\/go:build js && wasm$/m);
    assert.ok(entry.includes('"syscall/js"'));
    for (const forbidden of ['"os"', '"net"', 'time.Now(']) assert.ok(!entry.includes(forbidden));
    assert.ok(/js\.Global\(\)\.Set\("aeieaNativeRead"/.test(entry), 'one function offered to the page');
  });

  it('the vendored modules are exactly the two pinned ones, and the build reads nothing else', () => {
    const modules = fs.readFileSync(path.join(NATIVE, 'go', 'vendor', 'modules.txt'), 'utf8');
    const named = [...modules.matchAll(/^# (\S+) (\S+)$/gm)].map((m) => ({ module: m[1], version: m[2] }));
    assert.deepEqual(named, hashes.modules.map(({ module, version }) => ({ module, version })));
    for (const m of named) assert.ok(fs.existsSync(path.join(NATIVE, 'go', 'vendor', m.module)), `${m.module} is vendored`);
  });

  it('a rebuild in a clean temporary directory with the pinned toolchain reproduces the committed bytes exactly (skipped, and said so, where the toolchain cannot be had)', (t) => {
    const probe = spawnSync('go', ['version'], { encoding: 'utf8', env: { ...process.env, GOTOOLCHAIN: 'go1.27.3' }, cwd: path.join(NATIVE, 'go') });
    if (probe.status !== 0 || !/go1\.27\.3/.test(probe.stdout)) { t.skip(`the pinned Go toolchain is not available here (${(probe.stderr || probe.stdout || 'no go on the path').trim().split('\n')[0]}); the rebuild check runs where it is`); return; }
    const r = spawnSync('bash', [path.join(ROOT, 'scripts', 'build-native.sh'), '--check'], { encoding: 'utf8', timeout: 600000 });
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
    assert.match(r.stdout, /verify\.wasm reproduces: [0-9a-f]{64}/);
    assert.match(r.stdout, /wasm_exec\.js reproduces/);
    assert.match(r.stdout, /HASHES\.json reproduces/);
  });
});
