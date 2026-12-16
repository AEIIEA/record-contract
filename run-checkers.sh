#!/bin/sh
# The five checkers in checkers/, each built and run against the case package where its toolchain is
# installed. Nothing is fetched: cargo runs --offline, Go with GOPROXY=off and GOTOOLCHAIN=local.
# Each is built from a copy in a temporary folder, so nothing is left in the repository. One line per
# checker: its runner's result, or "skipped" and why. A toolchain older than a checker needs is a skip,
# decided by version before building. Exit 1 if any checker that ran did not agree on every case, or
# would not build with a toolchain new enough for it.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here" || exit 1
say() { echo "run-checkers.sh: $*"; }
case "$here" in *" "*) say "this folder's path has a space ($here); clone or move it into a folder whose path has no space"; exit 1 ;; esac

pkg=assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz
want=$(cut -d' ' -f1 "$pkg.sha256")
command -v python3 >/dev/null 2>&1 || { say "python3 is needed to run the package's runner, and was not found"; exit 1; }
got=$(python3 -I -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$pkg")
[ "$want" = "$got" ] || { say "the case package does not match its fingerprint"; exit 1; }
case "$(openssl version 2>/dev/null)" in
  OpenSSL\ 3.*) ;;
  *) say "every checker calls OpenSSL 3 to check the witness's timestamps; this openssl says \"$(openssl version 2>/dev/null)\". Install OpenSSL 3 and put it first on your PATH."; exit 1 ;;
esac

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT
case "$tmp" in *" "*) say "the temporary folder's path has a space ($tmp); set TMPDIR to a folder without one"; exit 1 ;; esac
ran=0; skipped=0; bad=0

# run NAME COMMAND: all the cases through the package's own runner, in a fresh copy of the package.
run() {
  mkdir "$tmp/pkg-$1" && tar -xzf "$pkg" -C "$tmp/pkg-$1" || { say "$1: could not unpack the package"; bad=$((bad + 1)); return; }
  out=$(cd "$tmp/pkg-$1/aeiiea-conformance-0.3.0" && python3 -I runner/run.py --checker "$2" 2>&1 | tail -n 1)
  ran=$((ran + 1))
  case "$out" in
    "cases: 231 required, 231 ran, 231 agree;"*) echo "$1: $out" ;;
    *) echo "$1: $out"; say "$1 did not agree on every case"; bad=$((bad + 1)) ;;
  esac
}
skip() { echo "$1: skipped ($2)"; skipped=$((skipped + 1)); }
# below A B: true when version A (dotted numbers) is older than version B.
below() {
  awk -v a="$1" -v b="$2" 'BEGIN { n = split(a, x, "."); m = split(b, y, "."); k = n > m ? n : m
    for (i = 1; i <= k; i++) { p = x[i] + 0; q = y[i] + 0; if (p < q) exit 0; if (p > q) exit 1 }
    exit 1 }'
}
# The lowest versions, tried on 16 Dec 2026: cargo 1.78 reads the Rust checker's lock file (version 4;
# 1.77 does not). Each Go checker needs the Go its go.mod's go line names: 1.24 for the review
# session's, 1.19 for Kimi's (the third argument to gobuild is the same floor, in case a go.mod has
# none). ChatGPT's Python checker needs Python 3.9 (str.removeprefix); the review session's runs on 3.8.
RUST_MIN=1.78
PY_CHATGPT_MIN=3.9
gobuild() { # gobuild NAME SOURCE-FOLDER LOWEST-TRIED
  need=$(sed -n 's/^go \([0-9][0-9.]*\).*/\1/p' "$2/go.mod" | head -n 1)
  if [ -z "$need" ] || below "$need" "$3"; then need=$3; fi
  if below "$gov" "$need"; then skip "$1" "Go $gov is older than the $need this checker needs"; return; fi
  cp -R "$2" "$tmp/src-$1"
  if (cd "$tmp/src-$1" && HOME="$tmp/home" GOCACHE="$tmp/gocache" GOPATH="$tmp/gopath" GOMODCACHE="$tmp/gomodcache" \
      GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0 go build -buildvcs=false -o "$tmp/$1" . ) > "$tmp/$1.log" 2>&1; then
    run "$1" "$tmp/$1"
  else
    cat "$tmp/$1.log"; say "$1 would not build"; bad=$((bad + 1))
  fi
}

cargov=$(cargo --version 2>/dev/null | sed -n 's/^cargo \([0-9][0-9.]*\).*/\1/p')
if ! command -v cargo >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1; then skip rust "cargo not found"
elif [ -z "$cargov" ]; then skip rust "could not read cargo's version"
elif below "$cargov" "$RUST_MIN"; then skip rust "cargo $cargov cannot read this lock file; $RUST_MIN or later is needed"
else
  cp -R checkers/rust "$tmp/src-rust"
  if (cd "$tmp/src-rust" && CARGO_TARGET_DIR="$tmp/rust-target" cargo build --release --offline --quiet) > "$tmp/rust.log" 2>&1; then
    run rust "$tmp/rust-target/release/aeiiea-check"
  else cat "$tmp/rust.log"; say "rust would not build"; bad=$((bad + 1)); fi
fi

if command -v go >/dev/null 2>&1; then
  gv=$(go env GOVERSION 2>/dev/null)
  gov=$(echo "$gv" | sed -n 's/^go\([0-9][0-9.]*\).*/\1/p')
  if [ -z "$gov" ]; then skip go "could not read Go's version from \"$gv\""; skip kimi-go "could not read Go's version from \"$gv\""
  else
    if ! below "$gov" 1.19; then echo "go: building with $gv; build with go1.27.5 or later for any use beyond this check (the Go team's scanner reports GO-2026-7038 below it)"; fi
    gobuild go checkers/go/checker 1.24
    gobuild kimi-go checkers/outside/kimi-go 1.19
  fi
else skip go "go not found"; skip kimi-go "go not found"; fi

run python "python3 -I $here/checkers/python/aeiiea_check.py"
pyv=$(python3 -I -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
if [ -z "$pyv" ]; then skip chatgpt-python "could not read Python's version"
elif below "$pyv" "$PY_CHATGPT_MIN"; then skip chatgpt-python "Python $pyv is older than the $PY_CHATGPT_MIN this checker needs"
else run chatgpt-python "python3 -I $here/checkers/outside/chatgpt-python/chatgpt-checker-updated-2026-11-22.py"; fi

if [ "$bad" -ne 0 ]; then say "$ran ran, $bad did not agree or would not build, $skipped skipped"; exit 1; fi
say "$ran ran, all agree on every case; $skipped skipped"
