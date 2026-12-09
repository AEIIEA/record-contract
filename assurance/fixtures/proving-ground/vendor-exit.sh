#!/usr/bin/env bash
# B′, the vendor-exit run (assurance/PORTABLE_BUNDLE_V0_1.md §9;
# IMPLEMENTATION_GATES.md step B′), reproducible and pinned.
#
#   assurance/fixtures/proving-ground/vendor-exit.sh <target directory outside the repository> <verifier commit>
#
# Step 1, on the machine with the repository: the verifier (shared/assurance
# without its tests) and the proving-ground bundle are exported from the
# named commit's own Git tree, never from the working tree, so what is
# tested is exactly that commit whatever the working tree holds; every
# exported file's blob hash is then compared with the commit's tree and
# the run stops on any drift (the outside reader's cold read of 4da931de,
# repair 2). Steps 2 to 7 run in the target with nothing from the
# repository but those copies, an empty environment (env -i: no AWS
# credential, no variable at all), and the network denied to the process
# by a Node preload that fails every socket, lookup, request and fetch.
# That preload is the honest limit of this script: it is not a machine
# with its cable pulled; the owner can repeat steps 2 to 7 on a laptop
# with the network off from the same two folders. Every result lands in
# the target as <step>.json with its exit code, and a summary prints at
# the end.
set -euo pipefail

TARGET="${1:?give a target directory outside the repository}"
PIN_ARG="${2:?give the verifier commit to pin: shared/assurance and the proving-ground bundle are exported from that exact tree}"
ROOT="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
RECORD_ID="sym_2026-10-11T15-10-17-311Z_534fac0efac34632"
BUNDLE_PATH="assurance/fixtures/proving-ground/bundle/aeiiea-bundle-$RECORD_ID"

case "$TARGET" in "$ROOT"/*) echo "the target must be outside the repository" >&2; exit 2;; esac
PIN="$(git -C "$ROOT" rev-parse --verify --quiet "${PIN_ARG}^{commit}")" || { echo "not a commit of this repository: $PIN_ARG" >&2; exit 2; }
TREE_VERIFIER="$(git -C "$ROOT" rev-parse --verify --quiet "$PIN:shared/assurance")" || { echo "$PIN has no shared/assurance" >&2; exit 2; }
TREE_BUNDLE="$(git -C "$ROOT" rev-parse --verify --quiet "$PIN:$BUNDLE_PATH")" || { echo "$PIN has no $BUNDLE_PATH" >&2; exit 2; }
mkdir -p "$TARGET"
TARGET="$(cd "$TARGET" && pwd)"

# ---- 1. the verifier and the bundle, exported from the pinned commit's tree ------
rm -rf "$TARGET/verifier" "$TARGET/bundle" "$TARGET/export" "$TARGET"/bundle-step* "$TARGET"/step*.json "$TARGET"/step*.exit "$TARGET"/step*.err
mkdir -p "$TARGET/export"
git -C "$ROOT" archive --format=tar "$PIN" shared/assurance "$BUNDLE_PATH" | tar -x -C "$TARGET/export"
rm -rf "$TARGET/export/shared/assurance/test"
mv "$TARGET/export/shared/assurance" "$TARGET/verifier"
mv "$TARGET/export/$BUNDLE_PATH" "$TARGET/bundle"
rm -rf "$TARGET/export"
# Proof of identity: each exported file's blob hash is the one in the pinned tree.
drift=0
while IFS= read -r f; do
  want="$(git -C "$ROOT" rev-parse --verify --quiet "$PIN:shared/assurance/${f#./}")" || want="(not in the tree)"
  have="$(git hash-object "$TARGET/verifier/$f")"
  [ "$want" = "$have" ] || { echo "drift from the pinned tree: shared/assurance/${f#./}" >&2; drift=1; }
done < <(cd "$TARGET/verifier" && find . -type f | sort)
while IFS= read -r f; do
  want="$(git -C "$ROOT" rev-parse --verify --quiet "$PIN:$BUNDLE_PATH/${f#./}")" || want="(not in the tree)"
  have="$(git hash-object "$TARGET/bundle/$f")"
  [ "$want" = "$have" ] || { echo "drift from the pinned tree: $BUNDLE_PATH/${f#./}" >&2; drift=1; }
done < <(cd "$TARGET/bundle" && find . -type f | sort)
[ "$drift" -eq 0 ] || exit 4
(cd "$TARGET/verifier" && find . -type f | sort | xargs sha256sum) > "$TARGET/verifier.sha256"
{
  printf 'verifier: shared/assurance (without test/) exported from commit %s; tree %s\n' "$PIN" "$TREE_VERIFIER"
  printf 'bundle: %s exported from the same commit; tree %s\n' "$BUNDLE_PATH" "$TREE_BUNDLE"
  if git -C "$ROOT" diff --quiet "$PIN" -- shared/assurance "$BUNDLE_PATH" 2>/dev/null; then
    echo 'working tree: the same files as the pinned commit (informational; the run used the exported bytes)'
  else
    echo 'working tree: differs from the pinned commit (informational; the run used the exported bytes, not the working tree)'
  fi
} > "$TARGET/verifier.commit"

# ---- 2. no credentials, no repository, no network ------------------------------
cat > "$TARGET/no-network.cjs" <<'EOF'
// Deny every network capability to this process (vendor exit, step 2).
const deny = (what) => function () { throw new Error(`network denied (vendor exit): ${what}`); };
const net = require('node:net');
net.connect = deny('net.connect'); net.createConnection = deny('net.createConnection'); net.Socket.prototype.connect = deny('net.Socket#connect');
const dns = require('node:dns');
dns.lookup = deny('dns.lookup'); dns.resolve = deny('dns.resolve'); dns.resolve4 = deny('dns.resolve4'); dns.promises.lookup = deny('dns.promises.lookup');
for (const m of ['node:http', 'node:https']) { const mod = require(m); mod.request = deny(`${m}.request`); mod.get = deny(`${m}.get`); }
require('node:tls').connect = deny('tls.connect');
globalThis.fetch = deny('fetch');
EOF
NODE_BIN="$(command -v node)"
# The denial itself, proved: a request through the preload fails before any packet.
probe="$(env -i "$NODE_BIN" --require "$TARGET/no-network.cjs" -e "try { require('node:https').get('https://example.com'); console.log('REACHED') } catch (e) { console.log(e.message) }")"
printf 'network probe under the preload: %s\n' "$probe" > "$TARGET/network-probe.txt"
case "$probe" in *"network denied"*) ;; *) echo "the network denial did not take: $probe" >&2; exit 3;; esac

verify() { # <step name> <folder>; the verifier's JSON to <step>.json, its exit code to <step>.exit
  set +e
  (cd "$TARGET" && env -i "$NODE_BIN" --require "$TARGET/no-network.cjs" "$TARGET/verifier/bin/aeiiea-verify.js" "$2" > "$TARGET/$1.json" 2> "$TARGET/$1.err")
  echo $? > "$TARGET/$1.exit"
  set -e
}
first_fail() { "$NODE_BIN" -e "const r=require(process.argv[1]); const f=r.checks.find(c=>c.status==='fail'); console.log(r.verdict + (f ? ' at ' + f.id + ': ' + f.reason : ''))" "$TARGET/$1.json"; }

# ---- 3. the untouched bundle ----------------------------------------------------
verify step3-untouched "$TARGET/bundle"

# ---- 4. the hand procedure from VERIFY.md ----------------------------------------
(cd "$TARGET/bundle" && {
  echo "== sha256sum -c checksums.sha256"; sha256sum -c checksums.sha256
  echo "== the record's hash and the carried commitment"
  sha256sum record/*.json | cut -d' ' -f1
  grep -o '"sha256":"sha256:[0-9a-f]*"' index/*.line.jsonl | sed 's/.*sha256:\([0-9a-f]*\).*/\1/'
  echo "== VERIFY.md says"; grep -o 'three of the [a-z]* verifier checks' VERIFY.md
}) > "$TARGET/step4-by-hand.txt" 2>&1

# ---- 5. one byte of the record altered -------------------------------------------
cp -r "$TARGET/bundle" "$TARGET/bundle-step5"
"$NODE_BIN" -e "
const fs=require('fs'); const p=process.argv[1]; const b=fs.readFileSync(p); const i=b.indexOf('The deficit regime'); b[i]='t'.charCodeAt(0); fs.writeFileSync(p,b);
" "$TARGET/bundle-step5/record/symposium-let-s-sherry-a-black-first-grade-student-534fac0efac34632-2026-10-11T151306451Z.json"
verify step5-one-byte "$TARGET/bundle-step5"

# ---- 6. one identity field edited in bundle.json, checksums regenerated ---------------
cp -r "$TARGET/bundle" "$TARGET/bundle-step6"
"$NODE_BIN" -e "
const fs=require('fs'); const p=process.argv[1]+'/bundle.json'; const b=JSON.parse(fs.readFileSync(p,'utf8')); b.record.source='elsewhere'; fs.writeFileSync(p, JSON.stringify(b,null,2)+'\n');
" "$TARGET/bundle-step6"
(cd "$TARGET/bundle-step6" && find . -type f ! -name checksums.sha256 | sed 's|^\./||' | sort | xargs sha256sum > checksums.sha256)
verify step6-bundle-json-edited "$TARGET/bundle-step6"

# ---- 7. the snapshot removed ------------------------------------------------------------
cp -r "$TARGET/bundle" "$TARGET/bundle-step7"
rm -r "$TARGET/bundle-step7/instrument"
verify step7-snapshot-removed "$TARGET/bundle-step7"

# ---- the summary ----------------------------------------------------------------------
{
  echo "vendor-exit run, $(date -u +%FT%TZ)"
  cat "$TARGET/verifier.commit"
  echo "verifier files: $(wc -l < "$TARGET/verifier.sha256") (checksums in verifier.sha256); every exported file's blob hash matched the pinned tree"
  echo "environment: env -i (no variable, no credential); $(cat "$TARGET/network-probe.txt")"
  echo "node: $("$NODE_BIN" --version)"
  echo "step 3, untouched:            $(first_fail step3-untouched) (exit $(cat "$TARGET/step3-untouched.exit"))"
  echo "  established:                $("$NODE_BIN" -e "console.log(require(process.argv[1]).established.map(s=>s.slice(0,80)+(s.length>80?'…':'')).join(' | '))" "$TARGET/step3-untouched.json")"
  echo "  not established:            $("$NODE_BIN" -e "console.log(require(process.argv[1]).notEstablished.map(s=>s.split(':')[0]).join('; '))" "$TARGET/step3-untouched.json")"
  echo "step 4, by hand:              $(sed -n '2,$p' "$TARGET/step4-by-hand.txt" | grep -c ': OK') files OK; hashes $(sed -n '/the record/{n;p;n;p}' "$TARGET/step4-by-hand.txt" | sort -u | wc -l | tr -d ' ') distinct (1 means the same twice); $(grep -o 'three of the [a-z]* verifier checks' "$TARGET/step4-by-hand.txt")"
  echo "step 5, one byte altered:     $(first_fail step5-one-byte) (exit $(cat "$TARGET/step5-one-byte.exit"))"
  echo "step 6, bundle.json edited:   $(first_fail step6-bundle-json-edited) (exit $(cat "$TARGET/step6-bundle-json-edited.exit"))"
  echo "step 7, snapshot removed:     $(first_fail step7-snapshot-removed) (exit $(cat "$TARGET/step7-snapshot-removed.exit"))"
} | tee "$TARGET/summary.txt"
