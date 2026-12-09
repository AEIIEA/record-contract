# How the runner calls a checker, and what it reads back

**The call.** For each case, the runner writes the case to a temporary JSON file. It then runs your
command, from this folder, with that file's path as its last argument:

```
<your command> /tmp/…/case.json
```

The case file holds `{ "case": "<id>", "kind": "<kind>", "inputs": { … } }`. Every path in `inputs` is
relative to this folder, but one: a bundle the runner unpacked for you (below) is given by its absolute
path.

**The answer.** Your checker prints one JSON object on standard output and exits 0. Anything it writes on
standard error goes into the report, and is never compared.
- An exit other than 0, or output that is not one JSON object, counts as the case not run.
- To say you don't run a kind, print `{ "notRun": "<why>" }`.

A case not run is never counted as agreeing.

## The kinds

**`bundle`** (§8.3 step 3). `inputs` is `{ "bundle": "<folder>", "map": "<file>" | null }`.
- Check the bundle in the folder, with the commit-to-snapshot map in the file (Annex A.3).
- `null` means no map at all: a checker with no map, as §8.3 step 3's "run again with no map" says.
- **A map your checker refuses** (Annex A.3: not JSON, not an object, or one of its four rules failing) is
  the caller's error, not the bundle's: check nothing with it, and exit 64 with nothing on standard
  output, as §6.7 says; the runner counts the case not run. No case in this package gives a refused map.
- Answer `{ "verdict": "…", "checks": [ { "id": "…", "status": "…", "code": "…" }, … ] }`, every check in
  your order. Other members are kept in the report and not compared.
- **A bundle kept as an archive.** Two vectors' bundles cannot be kept as folders everywhere: s98's is an
  empty folder, and s97's holds a file whose name is not UTF-8. Their `cases.json` entries name a tar archive
  (`inputs.archive`) in place of a folder. The runner unpacks it into an empty temporary folder and gives
  your checker that folder as `bundle`, as for any other bundle, so your checker needs nothing new. Where
  this machine's file system refuses a name (macOS refuses one that is not UTF-8), the case is not run, and
  the runner says why.

**`refusal`** (§8.3 step 4). `inputs` is `{ "target": "…" }`, a URL or a path to a file. Answer as for a
bundle; the expected result is `{ "verdict": "refused", "checks": [] }`.

**`coverage`** (§8.3 step 6, §7.6). `inputs` is the vector's: `record`, `line`, `inventory`, and
`dayFile` with `dayFileVersion` where the vector gives a day file. Where it gives none, the day file is
not given, so it is unavailable. **Some name a file that is not there, on purpose** (their case lists it
under `absent`): read such an input as not given, as §7.6 says ("An input missing"). Answer
`{ "outcome", "code", "steps": [ { "code", "status" }, … ] }`, and `"path"` where the walk finds one.

**`witness`** (§8.3 step 5, §7.5). `inputs` is the vector's own inputs, with two more members:
- `attime`, the time to judge the timestamp at;
- `policy`, the policy file.

Two kinds of path need you to act first:
- A path written `… (inside the package)` names a file inside the evidence package at `inputs.package`.
- A `root` written `two.pem, made by the reader as described` is the vector's `what`: the root and the
  chain files from the package, joined in that order.

Answer `{ "outcome": "established" | "not_established" | "not_checked", … }` with every field the vector's
`expected` lists. `not_checked` is §7.5's third outcome: no step failed, and one cannot be completed
because a tool, a file or the request is missing (a digest given in place of a request, for one). Give the
fields in the forms the text gives (`C=US, O=DigiCert, Inc., CN=…` for a name, as `-nameopt
utf8,sep_comma_plus_space` prints it; `2026-10-14T22:24:41Z` for a time). The expected fields are in
`cases.json`. Two of them are written as sentences, and the runner shows them without comparing them: `leftOut` and `note`. A third, `refusedBeforeTheTool`, is a
sentence that states a fact. Answer `true` for it where §7.5's step 4 refused the trust file, so that no
verification ran: neither step 5's `openssl ts -verify` nor step 8's `openssl verify`.

**`filename`** (§8.3 step 7). `inputs` is the vector's: `topic`, `sessionId`, `saveTime`, `artifactType`,
`schemaVersion`, `runType`. Answer `{ "filename", "key", "dayFile" }`, or `{ "refused": true }`.

## The runner

```
python3 runner/run.py --checker "<your command>" [--kind bundle] [--case <id>] [--report report.json] [--timeout 60]
```

It prints, for every vector:
- how many cases the vector requires;
- how many ran;
- how many agree;
- for each disagreement, what was expected and what came back, check by check, on status and code.

It exits 0 only when every case ran and every one agrees.
