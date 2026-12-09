#!/usr/bin/env bash
# The vendor-exit run for bundle 0.2 and verifier 0.2.0
# (assurance/HISTORICAL_INSTRUMENTS.md §12.5, §12.8 stage 6), reproducible
# and pinned. The B′ run of 2026-10-11 (../proving-ground/vendor-exit.sh)
# stays as it was; this is its successor for records verified against the
# instrument each was made with.
#
#   assurance/fixtures/historical/vendor-exit-0.2.sh <target directory outside the repository> <deploy commit>
#
# The commit must be deploy-shaped: its shared/assurance carries the
# commit-to-snapshot map (history/commits.json), which promote.sh writes into
# each promotion commit and nowhere else; the script refuses any other.
# Step 1, on the machine with the repository: the verifier (shared/assurance
# without its tests, with its map and its store of snapshots) and four
# bundles are exported from that commit's own Git tree, never from the
# working tree, and every exported file's blob hash is compared with the
# tree; the run stops on any drift. Steps 2 to 9 run in the target with
# nothing from the repository but those copies, an empty environment (env
# -i: no AWS credential, no variable at all), and the network denied to the
# process by a Node preload that fails every socket, lookup, request and
# fetch. That preload is the honest limit of this script: it is not a
# machine with its cable pulled; the same folders can be checked again on a
# laptop with the network off. Every result lands in the target as
# <step>.json with its exit code, and a summary prints at the end.
set -euo pipefail

TARGET="${1:?give a target directory outside the repository}"
PIN_ARG="${2:?give the deploy commit to pin: the verifier, its map and the bundles are exported from that exact tree}"
ROOT="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
PG="assurance/fixtures/proving-ground"
HIST="assurance/fixtures/historical"
B_PG="$PG/bundle-v0.2/aeiiea-bundle-sym_2026-10-11T15-10-17-311Z_534fac0efac34632"
B_PG01="$PG/bundle/aeiiea-bundle-sym_2026-10-11T15-10-17-311Z_534fac0efac34632"
B_OCT10="$HIST/bundle-v0.2/aeiiea-bundle-sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25"
B_OCT5="$HIST/bundle-v0.2/aeiiea-bundle-sym_2026-10-05T08-25-42-925Z_8578bb8ae85855d5"
TODAY_SNAPSHOT="f26bbaf477edf550aa5f44795e12c2bed96f6081a7b7c1642c81e3622a42a2e3"

case "$TARGET" in "$ROOT"/*) echo "the target must be outside the repository" >&2; exit 2;; esac
PIN="$(git -C "$ROOT" rev-parse --verify --quiet "${PIN_ARG}^{commit}")" || { echo "not a commit of this repository: $PIN_ARG" >&2; exit 2; }
git -C "$ROOT" cat-file -e "$PIN:shared/assurance/history/commits.json" 2>/dev/null || { echo "$PIN is not deploy-shaped: it carries no shared/assurance/history/commits.json (promote.sh writes one into each promotion commit)" >&2; exit 2; }
for b in "$B_PG" "$B_PG01" "$B_OCT10" "$B_OCT5"; do
  git -C "$ROOT" cat-file -e "$PIN:$b" 2>/dev/null || { echo "$PIN has no $b" >&2; exit 2; }
done
mkdir -p "$TARGET"
TARGET="$(cd "$TARGET" && pwd)"

# ---- 1. the verifier and the bundles, exported from the pinned commit's tree ------
rm -rf "$TARGET/verifier" "$TARGET/verifier-nomap" "$TARGET/bundles" "$TARGET/export" "$TARGET"/step*
mkdir -p "$TARGET/export" "$TARGET/bundles"
git -C "$ROOT" archive --format=tar "$PIN" shared/assurance "$B_PG" "$B_PG01" "$B_OCT10" "$B_OCT5" | tar -x -C "$TARGET/export"
rm -rf "$TARGET/export/shared/assurance/test"
mv "$TARGET/export/shared/assurance" "$TARGET/verifier"
mv "$TARGET/export/$B_PG" "$TARGET/bundles/proving-ground"
mv "$TARGET/export/$B_PG01" "$TARGET/bundles/proving-ground-v0.1"
mv "$TARGET/export/$B_OCT10" "$TARGET/bundles/2026-10-10"
mv "$TARGET/export/$B_OCT5" "$TARGET/bundles/2026-10-05"
rm -rf "$TARGET/export"
drift=0
check_tree() { # <exported folder> <path in the pinned tree>
  while IFS= read -r f; do
    want="$(git -C "$ROOT" rev-parse --verify --quiet "$PIN:$2/${f#./}")" || want="(not in the tree)"
    have="$(git hash-object "$1/$f")"
    [ "$want" = "$have" ] || { echo "drift from the pinned tree: $2/${f#./}" >&2; drift=1; }
  done < <(cd "$1" && find . -type f | sort)
}
check_tree "$TARGET/verifier" shared/assurance
check_tree "$TARGET/bundles/proving-ground" "$B_PG"
check_tree "$TARGET/bundles/proving-ground-v0.1" "$B_PG01"
check_tree "$TARGET/bundles/2026-10-10" "$B_OCT10"
check_tree "$TARGET/bundles/2026-10-05" "$B_OCT5"
[ "$drift" -eq 0 ] || exit 4
(cd "$TARGET/verifier" && find . -type f | sort | xargs sha256sum) > "$TARGET/verifier.sha256"
{
  printf 'verifier: shared/assurance (without test/) exported from commit %s; tree %s\n' "$PIN" "$(git -C "$ROOT" rev-parse "$PIN:shared/assurance")"
  printf 'its map: history/commits.json, %s commits, heads %s\n' \
    "$(node -e "console.log(Object.keys(require(process.argv[1]).commits).length)" "$TARGET/verifier/history/commits.json")" \
    "$(node -e "console.log(require(process.argv[1]).scope.heads.map(h=>h.slice(0,8)).join(', '))" "$TARGET/verifier/history/commits.json")"
  printf 'bundles: proving ground (0.2 and 0.1), 2026-10-10 and 2026-10-05, exported from the same commit\n'
} > "$TARGET/verifier.commit"
# A copy of the verifier without its map: what a verifier taken from a
# working branch is.
cp -r "$TARGET/verifier" "$TARGET/verifier-nomap"
rm "$TARGET/verifier-nomap/history/commits.json"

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
probe="$(env -i "$NODE_BIN" --require "$TARGET/no-network.cjs" -e "try { require('node:https').get('https://example.com'); console.log('REACHED') } catch (e) { console.log(e.message) }")"
printf 'network probe under the preload: %s\n' "$probe" > "$TARGET/network-probe.txt"
case "$probe" in *"network denied"*) ;; *) echo "the network denial did not take: $probe" >&2; exit 3;; esac

verify() { # <step name> <verifier folder> <bundle folder>
  set +e
  (cd "$TARGET" && env -i "$NODE_BIN" --require "$TARGET/no-network.cjs" "$2/bin/aeiiea-verify.js" "$3" > "$TARGET/$1.json" 2> "$TARGET/$1.err")
  echo $? > "$TARGET/$1.exit"
  set -e
}
said() { "$NODE_BIN" -e "
const r=require(process.argv[1]);
const odd=r.checks.filter(c=>c.status!=='pass').map(c=>c.id+' '+c.status+' '+c.code);
const d=r.declared?' (declared '+r.declared.bundleVersion+'/'+r.declared.profileVersion+', verified under '+r.profile.version+')':'';
const m=r.map?' [map: '+r.map.origin+', '+r.map.status+(r.map.digest?' sha256:'+r.map.digest.slice(0,8):'')+']':'';
console.log(r.verdict+d+(odd.length?'; '+odd.join(', '):'')+m);" "$TARGET/$1.json"; }

# ---- 3 to 5. the three records, each with its own material -----------------------
verify step3-proving-ground "$TARGET/verifier" "$TARGET/bundles/proving-ground"
verify step4-2026-10-10 "$TARGET/verifier" "$TARGET/bundles/2026-10-10"
verify step5-2026-10-05 "$TARGET/verifier" "$TARGET/bundles/2026-10-05"

# ---- 6. 2026-10-10 handed today's snapshot, checksums regenerated -------------------
cp -r "$TARGET/bundles/2026-10-10" "$TARGET/step6-bundle"
cp "$TARGET/verifier/history/snapshots/$TODAY_SNAPSHOT.json" "$TARGET/step6-bundle/instrument/snapshot.json"
(cd "$TARGET/step6-bundle" && find . -type f ! -name checksums.sha256 | sed 's|^\./||' | sort | xargs sha256sum > checksums.sha256)
verify step6-today-s-snapshot "$TARGET/verifier" "$TARGET/step6-bundle"

# ---- 7. the v0.1 bundle of the proving ground, under the 0.2.0 verifier ----------------
verify step7-v0.1-bundle "$TARGET/verifier" "$TARGET/bundles/proving-ground-v0.1"

# ---- 8. a verifier without its map ----------------------------------------------------
verify step8-no-map "$TARGET/verifier-nomap" "$TARGET/bundles/proving-ground"

# ---- 9. the hand procedure from VERIFY.md, on the partial bundle -------------------------
(cd "$TARGET/bundles/2026-10-05" && {
  echo "== sha256sum -c checksums.sha256"; sha256sum -c checksums.sha256
  echo "== the record's hash and the carried commitment"
  sha256sum record/*.json | cut -d' ' -f1
  grep -o '"sha256":"sha256:[0-9a-f]*"' index/*.line.jsonl | sed 's/.*sha256:\([0-9a-f]*\).*/\1/'
  echo "== VERIFY.md says"; grep -o 'The verdict it was made with | [^|]*' VERIFY.md
}) > "$TARGET/step9-by-hand.txt" 2>&1

# ---- the summary ----------------------------------------------------------------------
{
  echo "vendor-exit run (bundle 0.2), $(date -u +%FT%TZ)"
  cat "$TARGET/verifier.commit"
  echo "verifier files: $(wc -l < "$TARGET/verifier.sha256") (checksums in verifier.sha256); every exported file's blob hash matched the pinned tree"
  echo "environment: env -i (no variable, no credential); $(cat "$TARGET/network-probe.txt")"
  echo "node: $("$NODE_BIN" --version)"
  echo "step 3, the proving ground:          $(said step3-proving-ground) (exit $(cat "$TARGET/step3-proving-ground.exit"))"
  echo "step 4, 2026-10-10:                  $(said step4-2026-10-10) (exit $(cat "$TARGET/step4-2026-10-10.exit"))"
  echo "step 5, 2026-10-05:                  $(said step5-2026-10-05) (exit $(cat "$TARGET/step5-2026-10-05.exit"))"
  echo "step 6, 2026-10-10 with today's:     $(said step6-today-s-snapshot) (exit $(cat "$TARGET/step6-today-s-snapshot.exit"))"
  echo "step 7, the v0.1 bundle:             $(said step7-v0.1-bundle) (exit $(cat "$TARGET/step7-v0.1-bundle.exit"))"
  echo "step 8, a verifier without its map:  $(said step8-no-map) (exit $(cat "$TARGET/step8-no-map.exit"))"
  echo "step 9, by hand on 2026-10-05:       $(grep -c ': OK' "$TARGET/step9-by-hand.txt") files OK; hashes $(sed -n '/the record/{n;p;n;p}' "$TARGET/step9-by-hand.txt" | sort -u | wc -l | tr -d ' ') distinct (1 means the same twice); VERIFY.md: $(grep -o 'The verdict it was made with | [^|]*' "$TARGET/step9-by-hand.txt" | sed 's/The verdict it was made with | //' | head -1)"
} | tee "$TARGET/summary.txt"
