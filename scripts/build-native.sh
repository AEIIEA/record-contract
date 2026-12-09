#!/usr/bin/env bash
# The one build command for the witness's native reading module (the
# specification's draft 3, §3b): the Go source under
# shared/assurance/witness/native/go, compiled for the browser and Node by
# the pinned toolchain only (go1.27.3, forced here so no other version ever
# builds it), from the vendored modules only (no registry read), with
# -trimpath and -buildvcs=false so the bytes depend on the source and the
# toolchain alone, stripped; the matching wasm_exec.js copied from that
# toolchain and no other; HASHES.json written with both files' SHA-256.
#
#   scripts/build-native.sh            build, copy the runtime, write HASHES.json
#   scripts/build-native.sh --check    rebuild in a clean temporary directory and
#                                      compare with the committed bytes; exit 1 on
#                                      any difference (the rebuild check the tests run)
#
# Never run on the deploy: the module is committed as bytes and loaded as
# such. Reads no secret; contacts nothing but the Go toolchain download
# the first time go1.27.3 is asked for on a machine that lacks it. go1.27.3
# since 31 Oct: GO-2026-6809, crypto/x509's denylist of compromised
# intermediates, missing before it, found by the dependency check.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NATIVE="$ROOT/shared/assurance/witness/native"
SRC="$NATIVE/go"
TOOLCHAIN="go1.27.3"
export GOTOOLCHAIN="$TOOLCHAIN"
export GOFLAGS="-mod=vendor"
export CGO_ENABLED=0

sha() { sha256sum "$1" | cut -c1-64; }

build_into() {
  local out="$1"
  mkdir -p "$out"
  ( cd "$SRC" && GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/verify.wasm" . )
  local goroot
  goroot="$(cd "$SRC" && go env GOROOT)"
  cp "$goroot/lib/wasm/wasm_exec.js" "$out/wasm_exec.js"
  local version
  version="$(cd "$SRC" && go version | awk '{print $3}')"
  if [ "$version" != "$TOOLCHAIN" ]; then echo "build-native: the toolchain in use is $version, not $TOOLCHAIN" >&2; exit 1; fi
  node -e '
    const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");
    const out = process.argv[1], src = process.argv[2];
    const file = (p) => { const b = fs.readFileSync(p); return { bytes: b.length, sha256: crypto.createHash("sha256").update(b).digest("hex") }; };
    const sum = fs.readFileSync(path.join(src, "go.sum"), "utf8").trim().split("\n").filter((l) => !/\/go\.mod /.test(l)).map((l) => { const [m, v, h] = l.split(/\s+/); return { module: m, version: v, hash: h }; });
    const hashes = { toolchain: process.argv[3], command: "GOOS=js GOARCH=wasm GOTOOLCHAIN=go1.27.3 GOFLAGS=-mod=vendor CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=\"-s -w\" -o verify.wasm .", modules: sum, module: file(path.join(out, "verify.wasm")), runtime: file(path.join(out, "wasm_exec.js")) };
    fs.writeFileSync(path.join(out, "HASHES.json"), JSON.stringify(hashes, null, 2) + "\n");
  ' "$out" "$SRC" "$TOOLCHAIN"
}

if [ "${1:-}" = "--check" ]; then
  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  build_into "$TMP"
  status=0
  for f in verify.wasm wasm_exec.js; do
    committed="$(sha "$NATIVE/$f")"; rebuilt="$(sha "$TMP/$f")"
    if [ "$committed" = "$rebuilt" ]; then echo "build-native: $f reproduces: $committed"; else echo "build-native: $f DIFFERS: committed $committed, rebuilt $rebuilt" >&2; status=1; fi
  done
  if cmp -s "$NATIVE/HASHES.json" "$TMP/HASHES.json"; then echo "build-native: HASHES.json reproduces"; else echo "build-native: HASHES.json DIFFERS" >&2; diff "$NATIVE/HASHES.json" "$TMP/HASHES.json" >&2 || true; status=1; fi
  exit $status
fi

build_into "$NATIVE"
echo "build-native: built $NATIVE/verify.wasm ($(stat -c %s "$NATIVE/verify.wasm") bytes, sha256 $(sha "$NATIVE/verify.wasm")) and copied wasm_exec.js (sha256 $(sha "$NATIVE/wasm_exec.js")) with $TOOLCHAIN; HASHES.json written"
