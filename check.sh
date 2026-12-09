#!/bin/sh
# The one command: the case package's fingerprint, all of its cases through this checker, and the
# checker's own tests. Offline: nothing is fetched from the network. Needs Node 22 or later,
# Python 3 and OpenSSL 3. Stops at the first step that fails, and says why.
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here" || exit 1
fail() { echo "check.sh: $*"; exit 1; }
case "$here" in
  *" "*) fail "this folder's path has a space ($here). Some of the checker's tests can't run from such a path in this release: clone or move it into a folder whose path has no space, and run check.sh again." ;;
esac

for tool in node python3 openssl; do
  command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed and was not found"
done
case "$(node --version)" in v22.*|v23.*|v24.*|v25.*|v26.*) ;; *) echo "check.sh: note: written for Node 22 or later; this is $(node --version)";; esac
case "$(openssl version 2>/dev/null)" in
  OpenSSL\ 3.*) ;;
  *) fail "OpenSSL 3 is needed for the timestamp checks; this openssl says \"$(openssl version 2>/dev/null)\". A Mac's built-in openssl is LibreSSL and is not enough: install OpenSSL 3 (for example 'brew install openssl@3') and put it first on your PATH." ;;
esac

# 1. The case package against its fingerprint, read from its .sha256 file.
pkg=assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz
want=$(cut -d' ' -f1 "$pkg.sha256")
got=$(node -e 'process.stdout.write(require("crypto").createHash("sha256").update(require("fs").readFileSync(process.argv[1])).digest("hex"))' "$pkg") || fail "1. could not read the case package"
[ "$want" = "$got" ] || fail "1. the case package does not match its fingerprint"
echo "check.sh: 1. the case package matches its fingerprint, $want"

# 2. Every case through this checker, with the package's own runner. The runner splits its
# checker command at spaces, so the checker is reached through a link whose path has none.
tmp=$(mktemp -d) || fail "could not make a temporary folder"
trap 'rm -rf "$tmp"' EXIT
case "$tmp" in *" "*) fail "the temporary folder's path has a space ($tmp); set TMPDIR to a folder without one";; esac
ln -s "$here" "$tmp/repo"
tar -xzf "$pkg" -C "$tmp" || fail "2. could not unpack the case package"
if ( cd "$tmp/aeiiea-conformance-0.3.0" && python3 -I runner/run.py --checker "node $tmp/repo/assurance/outside-checkers/reference-adapter.js" ) > "$tmp/run.txt" 2>&1; then :; else
  cat "$tmp/run.txt"; fail "2. the runner failed; its output is above"
fi
tail -n 1 "$tmp/run.txt"
grep -q "cases: 231 required, 231 ran, 231 agree" "$tmp/run.txt" || { cat "$tmp/run.txt"; fail "2. not every case agreed; the table is above"; }
echo "check.sh: 2. all 231 cases agree"

# 3. The checker's own tests. GOPROXY=off: where Go is installed, the WebAssembly rebuild test
# would otherwise download its pinned toolchain; with it off, that test skips and says so.
# A suite that cannot load is a failure here on every Node version, whatever Node's exit code.
( cd shared/assurance && GOPROXY=off node --test --test-reporter=tap 'test/**/*.test.js' ) > "$tmp/tests.txt" 2>&1
status=$?
if [ "$status" -ne 0 ] || grep -q '^ *not ok' "$tmp/tests.txt"; then
  grep -n '^ *not ok' "$tmp/tests.txt" | head -n 40
  tail -n 40 "$tmp/tests.txt"
  fail "3. the checker's tests failed (the failing ones are listed above)"
fi
grep -E '^# (tests|pass|fail|skipped)' "$tmp/tests.txt"
echo "check.sh: 3. the checker's tests pass"
echo "check.sh: all three held"
