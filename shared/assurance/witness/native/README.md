# The native reading module

The witness's "independent timestamp" reading in Go (the specification `assurance/PLAN-2026-10-15-witness-stage-3-step-3.md`, draft 3), compiled once to a WebAssembly module that Node runs for the equivalence harness and that a page may load on a visitor's request. The assurance layer's first compiled dependency, taken on the owner's word of 2026-10-15 after the reader's review of draft 3.

## What is here

| File | What it is |
|---|---|
| `go/reading/reading.go` | the reading: the specification's §1 steps 2 to 9 and the lab's checks of §3c, each a named step with a stable code; the structures read with the standard library's `encoding/asn1` and by the pinned timestamp module, which must agree; the signature over the signed attributes verified over the bytes as they stand by `x509.CheckSignature`; the path by `crypto/x509` at the explicit time with the pinned anchor alone in the roots; the lab's checks over the signer and the token only |
| `go/main_wasm.go` | the browser and Node entry: one function, `aeieaNativeRead(request, response, trustPem, untrustedPem, snapshotDigest, at)`, returning the reading's JSON; `syscall/js` here and nowhere else |
| `go/cmd/witness-native` | a command line over the same reading, for the lab's own use; not what the harness measures |
| `go/go.mod`, `go/go.sum`, `go/vendor/` | the module at `go 1.27`, `toolchain go1.27.3` (since 31 Oct; `go1.27.0` before); the two timestamp modules pinned by pseudo-version and `go.sum` hash and vendored, so the build reads no registry |
| `verify.wasm` | the module, the committed bytes a page loads and the harness runs |
| `wasm_exec.js` | the Go runtime script, copied from the pinned toolchain's `lib/wasm` and no other |
| `HASHES.json` | the toolchain, the one command, the two modules with their hashes, and the SHA-256 and size of the module and the runtime script |
| `reading.js` | the reading composed: the snapshot step, the module's one function, the policy step; no Node API, the same source in Node and in a page (it rides in the verifier's browser copy, `shared/assurance/browser/`) |
| `load-node.js` | loads the committed bytes in Node, in a bare context with only what a page offers, through the runtime script; what the equivalence harness measures |
| `load-browser.js` | loads the committed bytes in a page: the runtime script by a script element with its integrity attribute, the module fetched and hashed on the device with the browser's own SHA-256, both compared with `HASHES.json`'s values before anything runs; the same `{ read, bytes, sha256 }` as `load-node.js`; held equal to Node's decision in a real Chromium by `test/witness-browser-copy.test.js` where one is installed |

## The one build command

```
scripts/build-native.sh
```

which runs, under `GOTOOLCHAIN=go1.27.3 GOFLAGS=-mod=vendor CGO_ENABLED=0`, in `go/`:

```
GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags='-s -w' -o ../verify.wasm .
```

then copies `wasm_exec.js` from that toolchain and writes `HASHES.json`. The toolchain is forced, so no other version ever builds the module; `-trimpath` and `-buildvcs=false` keep paths and repository state out of the bytes; the vendored modules are the only sources read. The module is never built on the deploy; it is committed as bytes.

## The checks the suite runs

`test/witness-native-build.test.js`: the files hash to what `HASHES.json` says; the module imports only what the runtime script offers, under Go's one import module; the runtime script is the Go Authors'; the reading's Go source reads no file, network, clock or environment; the vendored modules are exactly the two pinned ones; and, where the pinned toolchain can be had, `scripts/build-native.sh --check` rebuilds in a clean temporary directory and compares, byte for byte. A rebuild that differs fails the suite.

## Size

8,238,799 bytes; about 2.3 MB gzipped. Loaded by a page only on the visitor's request, never on a page's load path (the reader's condition; step 4 wires it, not this step).

## The toolchain moved, 31 Oct

**From go1.27.0 to go1.27.3**, the newest 1.27 patch (released 19 Oct), by the owner's word of 31 Oct,
with no exception. The dependency check (`scripts/audit-deps.sh`, GitHub's run 1529) found
GO-2026-6809 (CVE-2026-111943, published 21 Oct): from 1.27.0 to before 1.27.3, `crypto/x509`'s
`Certificate.Verify` lacks the denylist that makes it refuse known untrustworthy intermediates.
`govulncheck` says the reader reaches `Verify`, on the DigiCert chain.

- **The rebuild:** the one command, `scripts/build-native.sh`, then `--check`, which reproduces
  byte for byte.
- **The module:** `sha256:d288b82f950c552aac5b5245b804aec4401d2cc0f196aeb82f1c962184f9d264`,
  8,278,426 bytes. It was `95610227…`, 8,263,703 bytes.
- **The runtime script, `wasm_exec.js`:** unchanged.
- **The modules vendored:** the same two, verified.
- **Every witness test still verifies,** the 14 Oct token among them.

The module ships with checker 0.3.0 (`shared/assurance/releases.json`, `witnessReader`).

## Provenance

Go: the Go Authors, BSD-3-Clause, the `go1.27.3` release (since 31 Oct; `go1.27.0` from 15 Oct) fetched by Go's own toolchain mechanism and recorded by version in `go.mod`. `github.com/digitorus/timestamp` (BSD-2-Clause, Digitorus B.V.) and `github.com/digitorus/pkcs7` (MIT, a maintained fork of `fullsailor/pkcs7`), at the pseudo-versions in `go.sum`, chosen in the alternatives comparison (`assurance/SPIKE-2026-10-15-alternatives-comparison.md`) and the reader's review of it. Updated only by a dated decision after a review of the change, as the policy file is.
