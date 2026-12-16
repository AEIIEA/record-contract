#!/bin/sh
# Checks this folder against a release's manifest. Give the manifest's SHA-256 as the one argument,
# from the release's commit message or its tag, never from the files here: a folder could carry a
# manifest made to fit its own changes. It checks that MANIFEST.json has that SHA-256, that every file
# it lists is here with its SHA-256 and size, and that no other file is here but .git. It checks bytes:
# not the executable bit (a Windows clone keeps none), and it does not see an empty folder. Needs Python 3.
set -u
here=$(cd "$(dirname "$0")" && pwd)
if [ "$#" -ne 1 ]; then
  echo "usage: sh check-manifest.sh <the manifest's SHA-256, from the release's commit message or tag>"
  exit 64
fi
command -v python3 >/dev/null 2>&1 || { echo "check-manifest.sh: python3 is needed, and was not found"; exit 1; }
exec python3 -I - "$here" "$1" <<'EOF'
import hashlib, json, os, re, sys

root, given = sys.argv[1], sys.argv[2].strip().lower()
say = lambda m: print(f"check-manifest.sh: {m}")
if given.startswith("sha256:"):
    given = given[7:]
if not re.fullmatch(r"[0-9a-f]{64}", given):
    say("the digest must be 64 hex digits, as the release's commit message gives it")
    sys.exit(64)

def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

mpath = os.path.join(root, "MANIFEST.json")
if not os.path.isfile(mpath) or os.path.islink(mpath):
    say("there is no MANIFEST.json here")
    sys.exit(1)
got = digest(mpath)
if got != given:
    say(f"MANIFEST.json is not the manifest you named: its SHA-256 is {got}; take the digest from the release's commit message or tag, not from this message")
    sys.exit(1)
say(f"MANIFEST.json has the SHA-256 you gave, {given}")

listed = {f["path"]: f for f in json.load(open(mpath, "rb"))["files"]}
problems = []
for rel, f in sorted(listed.items()):
    p = os.path.join(root, *rel.split("/"))
    if os.path.islink(p) or not os.path.isfile(p):
        problems.append(f"missing: {rel}")
    elif os.path.getsize(p) != f["bytes"] or digest(p) != f["sha256"]:
        problems.append(f"changed: {rel}")

for d, dirs, names in os.walk(root):
    if d == root:
        dirs[:] = [x for x in dirs if x != ".git"]
        names = [x for x in names if x != ".git"]
    for x in dirs:
        if os.path.islink(os.path.join(d, x)):
            names.append(x)
    for x in names:
        rel = os.path.relpath(os.path.join(d, x), root).replace(os.sep, "/")
        if rel != "MANIFEST.json" and rel not in listed:
            problems.append(f"not in the manifest: {rel}")

if problems:
    for m in problems[:40]:
        say(m)
    if len(problems) > 40:
        say(f"and {len(problems) - 40} more")
    say(f"{len(problems)} file(s) do not match the manifest")
    sys.exit(1)
say(f"all {len(listed)} files it lists match their SHA-256 and size")
say("every file matches the manifest, and there is no other")
EOF
