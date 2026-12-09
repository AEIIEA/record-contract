#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 DeMar Pitman (AEIIEA). The licence text is LICENSES/Apache-2.0.txt.
"""The conformance runner: asks a checker every case in cases.json and tabulates where it agrees.

Run from the package's folder:

    python3 runner/run.py --checker "<your command>" [--kind bundle] [--case <id>] [--report report.json] [--timeout 60]

For each case it writes the case to a temporary JSON file, runs the checker with that file's path as its
last argument, from the package's folder, and reads one JSON object from its standard output
(INTERFACE.md). It needs no network and nothing but Python 3's standard library. It exits 0 only when every
case selected ran and every one agrees.
"""
import argparse
import json
import os
import shlex
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROSE = ("leftOut", "note")
# A fact the vectors write as a sentence: the checker answers true where it holds (INTERFACE.md, witness).
SAID_TRUE = ("refusedBeforeTheTool",)


def compare(kind, expected, got):
    """The differences between an expected result and a checker's answer, as short lines, by the agreement
    rule of the case's kind; an empty list is agreement."""
    out = []
    if not isinstance(got, dict):
        return ["the answer is not a JSON object"]
    if kind in ("bundle", "refusal"):
        if got.get("verdict") != expected["verdict"]:
            out.append("verdict: expected %s, got %s" % (expected["verdict"], json.dumps(got.get("verdict"))))
        want = expected["checks"]
        have = got.get("checks")
        if not isinstance(have, list):
            out.append("checks: not a list")
            return out
        for i in range(max(len(want), len(have))):
            w = want[i] if i < len(want) else None
            h = have[i] if i < len(have) and isinstance(have[i], dict) else None
            if w is None:
                out.append("check %d: none expected, got %s" % (i + 1, json.dumps(h)))
            elif h is None:
                out.append("check %d (%s): expected %s %s, got none" % (i + 1, w["id"], w["status"], w["code"]))
            elif [h.get("id"), h.get("status"), h.get("code")] != [w["id"], w["status"], w["code"]]:
                out.append("check %d: expected %s %s %s, got %s %s %s" % (i + 1, w["id"], w["status"], w["code"], h.get("id"), h.get("status"), h.get("code")))
        return out
    if kind == "coverage":
        for k in ("outcome", "code"):
            if got.get(k) != expected[k]:
                out.append("%s: expected %s, got %s" % (k, json.dumps(expected[k]), json.dumps(got.get(k))))
        want = expected["steps"]
        have = got.get("steps") if isinstance(got.get("steps"), list) else []
        for i in range(max(len(want), len(have))):
            w = want[i] if i < len(want) else None
            h = have[i] if i < len(have) and isinstance(have[i], dict) else {}
            if w is None or [h.get("code"), h.get("status")] != [w["code"], w["status"]]:
                out.append("step %d: expected %s, got %s" % (i + 1, json.dumps(w), json.dumps(h or None)))
        if "path" in expected and got.get("path") != expected["path"]:
            out.append("path: expected %s, got %s" % (json.dumps(expected["path"]), json.dumps(got.get("path"))))
        return out
    if kind == "witness":
        if got.get("outcome") != expected["outcome"]:
            return ["outcome: expected %s, got %s" % (expected["outcome"], json.dumps(got.get("outcome")))]
        for k, v in expected.items():
            if k in PROSE or k == "outcome":
                continue
            if k in SAID_TRUE:
                if got.get(k) is not True:
                    out.append("%s: expected true (%s), got %s" % (k, v, json.dumps(got.get(k))))
                continue
            if got.get(k) != v:
                out.append("%s: expected %s, got %s" % (k, json.dumps(v), json.dumps(got.get(k))))
        return out
    if kind == "filename":
        want = {"refused": True} if expected.get("refused") else {k: v for k, v in expected.items() if k != "note"}
        have = {"refused": True} if got.get("refused") is True else {k: got.get(k) for k in want}
        if have != want:
            out.append("expected %s, got %s" % (json.dumps(want), json.dumps(got)))
        return out
    return ["a kind the runner does not know: %s" % kind]


def unpack(archive, dest):
    """Unpack a vector's tar archive (a bundle kept as an archive, INTERFACE.md) into the empty folder dest:
    regular files and folders only, each name as its bytes, nothing outside dest. Returns the one folder the
    archive holds. A file system that refuses a name (macOS refuses one that is not UTF-8) raises OSError."""
    roots = set()
    with tarfile.open(os.path.join(HERE, archive), "r:") as t:
        for m in t.getmembers():
            parts = [x for x in m.name.split("/") if x]
            if m.name.startswith("/") or ".." in parts or not parts or not (m.isfile() or m.isdir()):
                raise ValueError("an archive entry this runner does not unpack: %r" % m.name)
            roots.add(parts[0])
            target = os.path.join(dest, *parts)
            if m.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = t.extractfile(m)
            with open(target, "wb") as out:
                out.write(src.read())
    if len(roots) != 1:
        raise ValueError("the archive holds %d folders, not one" % len(roots))
    return os.path.join(dest, roots.pop())


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--checker", required=True, help="the command that checks one case; the case file's path is added last")
    ap.add_argument("--kind", action="append", help="only cases of this kind (bundle, refusal, coverage, witness, filename); may be given again")
    ap.add_argument("--case", action="append", help="only this case, by its id; may be given again")
    ap.add_argument("--report", default="report.json", help="where to write the report (default report.json)")
    ap.add_argument("--timeout", type=float, default=60.0, help="seconds each case may take (default 60)")
    a = ap.parse_args()

    with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as f:
        doc = json.load(f)
    cases = [c for c in doc["cases"] if (not a.kind or c["kind"] in a.kind) and (not a.case or c["id"] in a.case)]
    command = shlex.split(a.checker)
    results = []
    with tempfile.TemporaryDirectory(prefix="aeiiea-case-") as tmp:
        for c in cases:
            case_file = os.path.join(tmp, "case.json")
            entry = {"case": c["id"], "vector": c["vector"], "kind": c["kind"], "ran": False, "agrees": False}
            inputs = c["inputs"]
            if c["kind"] == "bundle" and "archive" in inputs:
                # A bundle kept as an archive: unpacked into an empty folder, which the checker is given.
                try:
                    folder = unpack(inputs["archive"], tempfile.mkdtemp(prefix="aeiiea-archive-", dir=tmp))
                except (OSError, ValueError, tarfile.TarError) as e:
                    entry["notRun"] = "its bundle's archive could not be unpacked here: %s" % e
                    results.append(entry)
                    continue
                inputs = {k: v for k, v in inputs.items() if k != "archive"}
                inputs["bundle"] = folder
            with open(case_file, "w", encoding="utf-8") as f:
                json.dump({"case": c["id"], "kind": c["kind"], "inputs": inputs}, f)
            try:
                p = subprocess.run(command + [case_file], cwd=HERE, capture_output=True, timeout=a.timeout)
                entry["exit"] = p.returncode
                entry["stderr"] = p.stderr.decode("utf-8", "replace")[-2000:]
                answer = json.loads(p.stdout.decode("utf-8")) if p.returncode == 0 else None
            except subprocess.TimeoutExpired:
                entry["notRun"] = "timed out after %g s" % a.timeout
                answer = None
            except (ValueError, UnicodeDecodeError):
                entry["notRun"] = "the output is not one JSON object"
                answer = None
            if isinstance(answer, dict) and "notRun" in answer:
                entry["notRun"] = str(answer["notRun"])
            elif isinstance(answer, dict):
                entry["ran"] = True
                entry["answer"] = answer
                entry["differences"] = compare(c["kind"], c["expected"], answer)
                entry["agrees"] = not entry["differences"]
                if c["kind"] == "witness":
                    entry["notCompared"] = {k: c["expected"][k] for k in PROSE if k in c["expected"]}
            elif "notRun" not in entry:
                entry["notRun"] = "exit %s" % entry.get("exit")
            results.append(entry)

    by_vector = {}
    for r in results:
        v = by_vector.setdefault(r["vector"], {"vector": r["vector"], "required": 0, "ran": 0, "agree": 0, "cases": []})
        v["required"] += 1
        v["ran"] += 1 if r["ran"] else 0
        v["agree"] += 1 if r["agrees"] else 0
        v["cases"].append(r)
    vectors = list(by_vector.values())
    summary = {
        "cases": {"required": len(results), "ran": sum(1 for r in results if r["ran"]), "agree": sum(1 for r in results if r["agrees"])},
        "vectors": {"count": len(vectors), "agreeing": sum(1 for v in vectors if v["agree"] == v["required"])},
    }
    with open(a.report if os.path.isabs(a.report) else os.path.join(os.getcwd(), a.report), "w", encoding="utf-8") as f:
        json.dump({"package": doc.get("package"), "checker": a.checker, "summary": summary, "vectors": vectors}, f, indent=2, ensure_ascii=False)
        f.write("\n")

    for v in vectors:
        mark = "agrees" if v["agree"] == v["required"] else "DIFFERS"
        print("%-58s %-8s required %d, ran %d, agree %d" % (v["vector"], mark, v["required"], v["ran"], v["agree"]))
        for r in v["cases"]:
            if not r["ran"]:
                print("    %s: not run: %s" % (r["case"], r.get("notRun")))
            for d in r.get("differences", []):
                print("    %s: %s" % (r["case"], d))
    s = summary["cases"]
    print("\ncases: %d required, %d ran, %d agree; vectors: %d of %d agree" % (s["required"], s["ran"], s["agree"], summary["vectors"]["agreeing"], summary["vectors"]["count"]))
    return 0 if s["required"] and s["agree"] == s["required"] else 1


if __name__ == "__main__":
    sys.exit(main())
