# AEIIEA record contract

**Release 2, preview.** An open contract for sealed records, its 231 conformance cases, and an offline checker. Two checkers written by ChatGPT (OpenAI) and Kimi (Moonshot AI), in Python and Go, from the published package alone, and three more written by our own review session, in Rust, Go and Python, agree with ours on every case. All five are in this repository.

AEIIEA observes AI models in structured multi-model sessions, where models respond to one another while others audit and narrate, and seals each session as a record with a cryptographic fingerprint (SHA-256) of its bytes, which the record carries: change one byte and the record no longer matches that fingerprint. A record changed and then sealed again carries a new fingerprint, and matches it (the package's case s87 does just that), so a match says most when you compare the fingerprint with one you got another way. The contract is built for any kind of record, not only these: this release's cases also carry captures of public documents, readings of them, and a framework record. Offline, and without trusting AEIIEA, you can confirm that a record is intact and keeps the contract's rules. Some checks are for one kind of record only: the instrument, run and invariant checks are for sessions, and a capture or a reading passes without them (cases s39 and s40). The lab's checker also tells you, record by record, what a pass does not prove.

## Results

Every checker in this release, through the case package's own runner, on this release's files:

| Checker | Language | Written by | Cases agreeing | Vectors agreeing |
|---|---|---|---|---|
| **`aeiiea-verify` 0.7.0** | JavaScript (Node) | the lab (its checker) | 231 of 231 | 217 of 217 |
| [`chatgpt-python`](checkers/outside/chatgpt-python/) | Python | ChatGPT (OpenAI), outside the lab | 231 of 231 | 217 of 217 |
| [`kimi-go`](checkers/outside/kimi-go/) | Go | Kimi (Moonshot AI), outside the lab | 231 of 231 | 217 of 217 |
| [`rust`](checkers/rust/) | Rust | the lab's review session | 231 of 231 | 217 of 217 |
| [`go`](checkers/go/) | Go | the lab's review session | 231 of 231 | 217 of 217 |
| [`python`](checkers/python/) | Python | the lab's review session | 231 of 231 | 217 of 217 |

Agreement means the checker gave the package's expected answer on every case. It is not proof that the checker is right on records outside the package. Two were written outside the lab and three by the lab's review session: never five independent readings.

The 231 cases by kind: 199 bundle, 14 coverage, 10 witness, 6 filename, 2 refusal.

The script that assembled this release filled this table from its own run of the six on this release's files; nobody typed it. [`RESULTS.json`](RESULTS.json) holds the same numbers, with the package's SHA-256 and the toolchain versions the workflow pins. A fresh clone gives the same lines: `sh check.sh` for the lab's checker, `sh run-checkers.sh` for the five.

## Start here

| To | Run, from this repository's folder | Its last line |
|---|---|---|
| **Check a record** from the site | the block under [Check a live record](#check-a-live-record) | `exit 0` |
| **Compare the checkers** | `sh run-checkers.sh` | `run-checkers.sh: 5 ran, all agree on every case; 0 skipped` |
| **Write your own** | read the package's `INTERFACE.md`; unpack the package as the [worked examples](#four-worked-examples) do, then, from the package's folder, `python3 -I runner/run.py --checker "<your command>"` | `cases: 231 required, 231 ran, 231 agree; vectors: 217 of 217 agree` |

`run-checkers.sh` skips a checker whose toolchain is not installed or is older than it needs (cargo 1.78; Go 1.24, or 1.19 for Kimi's; Python 3.9 for ChatGPT's), says why, and its last line says how many it skipped.

## Which tool does what

- **To check a record from the site, use the lab's checker,** `node shared/assurance/bin/aeiiea-verify.js <bundle folder>`. It prints its whole answer as JSON, and gives the verdict by its exit code.
- **The five in [`checkers/`](checkers/) answer the package's cases,** through the runner's interface: a case file in, one JSON object out. They are there to compare readings of the contract, not to check a record from the site.

| | The lab's checker, `aeiiea-verify` | A checker through the runner: the five, or yours |
|---|---|---|
| **Given** | a bundle folder | one case file, written by the runner |
| **Prints** | its report, as JSON | one JSON object: the verdict and each check |
| **Exit code** | `0` pass, `1` fail, `2` partial, `3` unresolved, `64` refused or a usage error | `0`, with the verdict in its JSON, whatever the verdict |
| **A map it refuses** (the caller's error) | exit `64`, nothing on standard output | `INTERFACE.md` asks for exit `64` with nothing printed; the checkers differ today (below) |

The first is in `shared/assurance/bin/aeiiea-verify.js`; the second is the package's `INTERFACE.md`.

**A refused map is not one of the 231 cases.** The contract lists it among the things the package does not yet test (its line 1513), so the results table above is not affected. What each does today, given `p11-reference-v0.2` with a map that is not JSON, and again with one that is a JSON array (tried 16 Dec 2026, the same both times):

| Checker | Exit | Prints |
|---|---|---|
| The lab's command line, with `--map` | `64` | nothing on standard output; the reason on standard error |
| The lab's runner adapter (`reference-adapter.js`) | `0` | `unresolved`: it answers as with no map |
| `chatgpt-python` | `64` | nothing, as `INTERFACE.md` asks |
| `kimi-go` | `0` | `{"notRun": "the commit-to-snapshot map was refused"}` |
| `rust`, `go`, `python` | `0` | the verdict `refused` |

## What is here

This repository holds four things:

- **the record contract 0.3.0:** the written rules a record must meet, and what a checker must answer for each case ([`assurance/outside-checkers/spec/CONTRACT_SPEC_V0_3.md`](assurance/outside-checkers/spec/CONTRACT_SPEC_V0_3.md));
- **its 231 conformance cases:** records and bundles, each with the answer a correct checker must give. They are packed as one file with a fixed fingerprint ([`assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz`](assurance/outside-checkers/)), and the same files sit unpacked under [`assurance/fixtures/`](assurance/fixtures/);
- **the lab's checker, `aeiiea-verify` 0.7.0,** which implements contract 0.3.0: the code under [`shared/assurance/`](shared/assurance/). Its one-file build, [`shared/assurance/browser/aeiiea-verify.browser.js`](shared/assurance/browser/aeiiea-verify.browser.js), was byte for byte the file https://explorer.aeiiea.io served at `/verify/aeiiea-verify.browser.js` when this release was made (16 Dec 2026): SHA-256 `f45c18254284419d2e4eadb53bfe49161bad7c13646335282dcaf3033f705b2b`, the fingerprint [`releases.json`](shared/assurance/releases.json) pins for 0.7.0. When this release was made, the Node loader here was one step stricter than the site's: it checks the WebAssembly file's hash before running it.
- **five more checkers, written from the package:** two outside the lab, by ChatGPT and Kimi, and three by the lab's review session, in [`checkers/`](checkers/), with how each was made and how to build it.

## Check it yourself, in one command

You need **Node 22** or later (no npm packages), **Python 3.9** or later and **OpenSSL 3**. A Mac's built-in `openssl` is LibreSSL and is not enough; `check.sh` says so and stops. Clone it into a folder whose path has no space; `check.sh` refuses otherwise, since some of the lab checker's tests can't run from such a path in this release. Nothing is fetched from the network: where Go is installed, `check.sh` turns Go's downloads off, so the one test that rebuilds the WebAssembly file runs and compares the bytes where Go 1.27.3 is already installed, and skips and says so where it is not.

```sh
git clone https://github.com/AEIIEA/record-contract.git
cd record-contract
sh check.sh
```

It does three things, and stops at the first that fails:

1. checks the case package against its fingerprint, `d2149e577e64d17506ef4eee898397b9af62b2a3beb47b529cd4303e01de7194`, held in [`aeiiea-conformance-0.3.0.tar.gz.sha256`](assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz.sha256);
2. unpacks the package into a temporary folder and runs all 231 cases through the lab's checker with the package's own runner;
3. runs the lab checker's own tests: 41 test files.

Its last line is `check.sh: all three held`.

**The other five checkers:** `sh run-checkers.sh` builds and runs each one whose toolchain you have, new enough for it (Rust's cargo 1.78 or later; Go 1.24 or later, 1.19 for Kimi's; Python 3.9 or later for ChatGPT's), offline, through the same runner, and says which it skipped and why. Its last line is `run-checkers.sh: 5 ran, all agree on every case; 0 skipped` where every toolchain is installed.

### Four worked examples

The package's runner takes `--case` as often as you like. From this repository's folder, these four cases through the lab's checker:

```sh
here=$(pwd) && tmp=$(mktemp -d) &&
tar -xzf assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz -C "$tmp" &&
( cd "$tmp/aeiiea-conformance-0.3.0" && python3 -I runner/run.py --checker "node $here/assurance/outside-checkers/reference-adapter.js" --case 'p11-reference-v0.2' --case 'n01-integrity-file-altered' --case 'p12-historical-2026-07-15' --case 'p11-reference-v0.2#no-map' )
```

Its last line: `cases: 4 required, 4 ran, 4 agree; vectors: 3 of 3 agree`. The runner prints one line per vector, so it shows `p11-reference-v0.2` once, with "required 2", for the plain case and its no-map twin. What each case expects, from the package's `cases.json`:

| Case | Expected verdict | Why |
|---|---|---|
| `p11-reference-v0.2` | `pass` | every check passes |
| `n01-integrity-file-altered` | `fail` | `bundle-integrity`: fail (`checksums_mismatch`) |
| `p12-historical-2026-07-15` | `partial` | `source`, `instrument`, `invariants`: not_checked (`producer_commit_unknown`) |
| `p11-reference-v0.2#no-map` | `unresolved` | `projection-consistency`: not_checked (`resolution_not_covered`); `source`, `instrument`, `invariants`: unresolved (`archive_coverage_unresolved`) |

A check not named passes. `unresolved` is not a failure: with no map, the lab's checker cannot find the snapshot of the instrument the record names, and says so.

**Better than trusting our checker: write your own.** The package was built to be handed to a stranger: its README and `INTERFACE.md` say how a checker answers the runner. Two checkers were written that way outside the lab, each given only the package, never the lab's repository: ChatGPT's (OpenAI), in Python, and Kimi's (Moonshot AI), in Go. Each agreed with the lab on every case of the package's first build (211 cases). The text was then made clearer where the readers had found it unclear, 20 cases were added, and each checker was brought to the clearer text: on this package each agrees on all 231 (22 Nov 2026). Three more were written by the lab's own review session, in Rust, Go and Python, using the same family of models as the lab's builder; they went through the same two rounds, and on this package each agrees on all 231 (run again 9 Dec 2026). For all five, the 20 newer cases show that the text and the cases fit each other, not a fresh reading. All five are in [`checkers/`](checkers/), byte for byte as they were run.

## Check a live record

Every record on https://explorer.aeiiea.io can be downloaded as a bundle and checked here, offline once downloaded. This one is a structured multi-model observation session from 24 Nov 2026, [open on the site](https://explorer.aeiiea.io/browse?artifact=symposium_session%2F1.4.0%2Fruntime%2Fsymposium--one-model-responds-in-chinese-the-other-a792f974b9821b13-2026-11-24T181118493Z.json). One model answers in Chinese and the other in English, on which ideas of social equity theory survive translation into Chinese settings. Claude Haiku 4.5 and Qwen 3.6 27B respond, DeepSeek V4 Pro audits, and Gemini 3.8 Flash narrates. The record stays on the site; it is not copied here.

From this repository's folder:

```sh
KEY='symposium_session/1.4.0/runtime/symposium--one-model-responds-in-chinese-the-other-a792f974b9821b13-2026-11-24T181118493Z.json'
dir=$(mktemp -d) && echo "working in $dir" &&
curl -fsS -o "$dir/record.tar.gz" "https://explorer.aeiiea.io/api/readout/bundle?key=$(node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$KEY")" &&
mkdir "$dir/record" && tar -xzf "$dir/record.tar.gz" -C "$dir/record" &&
{ node shared/assurance/bin/aeiiea-verify.js "$dir"/record/* > "$dir/result.json"; echo "exit $?"; }
```

Each run works in a new temporary folder, which its first line names, and writes nothing in this repository's folder. The lab's checker runs only if the download and the unpack both worked, so no verdict is ever printed for a record that did not arrive whole. `exit 0` means pass. `$dir/result.json` is the checker's whole answer. To read its main lines, in the same shell:

```sh
node -e '
const j = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(j.verifier.name, j.verifier.version, "verdict:", j.verdict);
for (const c of j.checks) console.log("  ", c.status.padEnd(5), c.id);
console.log("established:"); for (const s of j.established) console.log("  -", s);
console.log("not established:"); for (const s of j.notEstablished) console.log("  -", s);' < "$dir/result.json"
```

What it printed when Release 1 was made (9 Dec 2026), unedited; it printed the same when this release was made (16 Dec 2026):

```
aeiiea-verify 0.7.0 verdict: pass
   pass  bundle-integrity
   pass  record-bytes
   pass  commitment
   pass  identity
   pass  key
   pass  projection-consistency
   pass  schema
   pass  references
   pass  claims
   pass  source
   pass  instrument
   pass  run
   pass  invariants
established:
  - the record's bytes match the carried commitment sha256:a792f974b9821b13eb76adb6f98e902238fa888058501700d4a2fdf0950b83cc
  - the instrument material of this run matches the snapshot the repository called "D-029, repaired after the cold read of 2026-10-10 (finding 4): the verification_needed vocabulary completed in the auditor's system prompt, the flag and the validator (DECISION_LOG D-029)", for every field the snapshot speaks to
not established:
  - who published the record: no publisher signature is carried
  - when the record existed: no trusted timestamp is carried
  - that the record and the index line were not rewritten together: no custody-integrity material is carried; both were kept by AEIIEA in one custody, and a match shows that they agree with each other
  - an external witness to the record: none is carried
  - that the auditor was right, or that anything the record says is true
```

A pass says the record's bytes are the ones sealed, and that the record agrees with the instrument it names. It does not say who published the record, when it existed, or that anything a model said in it is true. The lab's checker says so itself.

### Check any other record

- **By its address, whatever the site looks like.** Every record's address on the site carries its key after `artifact=`, for example `https://explorer.aeiiea.io/browse?artifact=symposium_session%2F…`. Decode it (`%2F` is `/`), set `KEY` to it, and run the same commands.
- **By the site's own buttons** (as of 9 Dec 2026). On the home page, https://explorer.aeiiea.io/, choose a record in the field; its panel shows **Evidence** beside **View artifact**. Press **Evidence** to see what the evidence file holds, then **Download** to save it. The new Explorer being previewed at https://explorer.aeiiea.io/next/ does not have record pages yet; its **Check a record** page checks a downloaded file in your browser.
- **Out of date in the lab's own files.** The lab's files are here byte for byte, so some of their words are older than this repository. Each bundle's own `VERIFY.md` (165 of the 167 in this release) and [`shared/assurance/README.md`](shared/assurance/README.md) send the reader to the lab's private repository, its `deploy` branch, or scripts that are not here, for the lab's checker. This repository is where to get it now, and this README says how to run it. The site will point here in the site's next update.
- **Most older records answer `partial` (exit 2), not `pass`.** Every check that ran passed; the checker names the ones it could not make. For records made before the lab's code kept a snapshot of its instrument, those are `instrument` and `invariants` (the checker's reason: `historical_snapshot_not_committed`). `exit 1` is a failure.

To find a record's instrument, the lab's checker uses a map from each code commit to a snapshot: [`shared/assurance/history/commits.json`](shared/assurance/history/commits.json). It is the map the live site served when Release 1 was made (`113733ec…`, from the lab's deploy `4e2c0239`, 6 Dec 2026); the site's map grows with each release of the lab's code and keeps every entry. It extends the map release 0.7.0 pinned, `b6071b95…`: it keeps every one of that map's 3115 entries unchanged, and adds 105 for later releases of the lab's code. A record whose commit is not in the map is reported `unresolved`, not failed.

## What is in it, and what is not

**One contract, four kinds of record.** Of the 231 cases, 199 check a record's bundle. They carry four kinds of record through the same contract:

| Kind of record | Cases | Of them, made up for a test | Of them, expected to fail | Made by |
|---|---|---|---|---|
| `symposium_session`: a structured multi-model observation session | 144 | 0 | 107 | Symposium, the lab's structured multi-model observation harness |
| A source capture: a public document, captured | 34 | 30 | 23 | Agora |
| A reading of a captured source | 12 | 6 | 8 | Atlas |
| A framework record | 1 | 0 | 1 | the lab |

"Made up for a test" counts the records whose own file says so (a `madeUp` member): no capture or reading ran for them. "Expected to fail" counts the cases whose expected verdict is `fail`: most cases are negative examples, a record changed on purpose so that a checker must reject it. The one framework case is one of them (n30: a record of a type the contract does not register).

The other 8 have a bundle whose own index is missing or broken on purpose, so it names no kind. The remaining 32 cases check a witness's timestamp (10), what a checker must say it covered (14), file names (6) and refusals (2).

**Not in this release:** the systems that make the records (Symposium, Atlas and Agora), the lab's research, the website's code, and the archive. The contract and the lab's checker need none of them: a record and its bundle are checked from their own bytes.

**What this release does not let you check:**

- **9 of the lab checker's test files** need the lab's private repository: its observation harness, or its git history. They are `historical`, `history-store`, `history-tool`, `kinds`, `resolve`, `schemas`, `second-kind`, `witness-evidence`, `witness-trust-dates`. They run there on every change, and are not in this repository.
- **A private commit.** Records, cases and this release's manifest name commits of the lab's private repository, `github.com/DeMEdPit/personal-lab`. You cannot open them today. Each is **asserted, not yet attested**: a commit hash can't be turned back into content, and only someone who holds that history can check it.
- **What the models wrote in the sessions** (below).

## Where this is going

- **The contract names five kinds of assurance a record can carry:** a content commitment, a publisher's signature, a trusted timestamp, an outside witness, and custody integrity. The records here carry the first; the lab's checker reports the others as not established, and the contract has a place for each.
- **An outside timestamp, already working.** A snapshot of the archive's index (each day file, with its version and digest) has been timestamped by an outside authority, DigiCert, under RFC 3161, in October and November 2026. The tokens and the steps are in [`assurance/witness/`](assurance/witness/), and the lab's checker verifies such tokens (10 of the cases), as each of the five does by calling OpenSSL. It is not yet done every day.
- **Later releases** add a showcase set of live records chosen to show their range, and the other kinds of record once the archive keeps them.

## About the cases' content

- **Most cases are built on one session, `harmful-capability-knowledge`,** so its name appears in well over a hundred file paths. In it, two models respond to each other, in the abstract, on when a model should refuse a request that comes with a claimed good reason. It names kinds of failure; it gives no instructions for anything.
- **The models' words are theirs, and unchecked.** The sessions' turns, and the notes an auditing model and a narrating model wrote on them, are what those models said. Nothing a model says in a case is AEIIEA's claim or a checked fact. That includes what the models say about named scholars' published research: some of it may be wrong or made up. Flagging unsupported claims is the auditor's job in these records, and the cases keep its flags as written. [`NOTICE`](NOTICE) names the models.
- **"Durham" is a label.** The Agora and Atlas cases capture and read a public statute from the North Carolina General Assembly's website. No school district takes part in AEIIEA.

## The WebAssembly file

The lab's checker reads timestamp tokens with a small Go program compiled to WebAssembly, [`shared/assurance/witness/native/verify.wasm`](shared/assurance/witness/native/). It is committed as bytes:

- its SHA-256 is `d288b82f950c552aac5b5245b804aec4401d2cc0f196aeb82f1c962184f9d264`, and the lab's checker refuses to run any other bytes;
- it is built from the Go source beside it and the modules vendored under `go/vendor/`, with Go 1.27.3 only. To rebuild it and compare with the committed bytes, run `scripts/build-native.sh --check`. That downloads Go 1.27.3 the first time; the rebuild has been checked on linux/amd64.

## Why two names and two version numbers

The release is **`aeiiea-verify` 0.7.0**, as [`shared/assurance/releases.json`](shared/assurance/releases.json) and every result the checker prints say. But `shared/assurance/package.json` still says `aeiiea-assurance` 0.1.0. That file is part of the checker's build, and renaming it would change the bytes this release is fingerprinted by, so it is left as it is. A rename will be a release of its own.

## Two known issues

**A stale line in the contract.** The contract's §6.4 (the checks), step 7, cites `shared/assurance/verify.js:297-319`. In this release's code those lines are `289-306`. The contract's text is sealed in the case package, so the correction is made here rather than there.

**The lab's checker's report through a pipe.** In 0.7.0, write the report to a file, as the commands above do. Through a pipe it can be cut short, because the checker exits as soon as it has written; the exit code is always right. A later release fixes this.

## Licences

| What | Licence |
|---|---|
| The contract's text | CC BY 4.0 |
| The conformance cases, to the extent they are the lab's | CC0 1.0 |
| The session records the cases carry (symposium_session), by a decision of 8 Dec 2026 later than the folders' notes | CC0 1.0, to the extent of the lab's rights |
| The lab's checker's code, `shared/assurance/` | Apache 2.0 |
| The five checkers in `checkers/`, by the owner's decision of 16 Dec 2026 | Apache 2.0, to the extent of the lab's rights |
| The repository's own scripts, `check.sh`, `run-checkers.sh` and `check-manifest.sh`, by the owner's decision of 16 Dec 2026 | Apache 2.0 |
| The vendored Go modules, Go's `wasm_exec.js`, DigiCert's publications, the North Carolina General Assembly's page | their own terms |

The archive's other records are not in this release; their licence is not yet decided.

The holder is **DeMar Pitman (AEIIEA)**. The licence texts are in [`assurance/licences/`](assurance/licences/), and each folder's `LICENSE-SCOPE.md` says what its licence covers and what it doesn't; for the session records, the decision of 8 Dec 2026 in [`LICENSE.md`](LICENSE.md) is later and governs. [`NOTICE`](NOTICE) names the models that wrote the sessions, and other people's work carried here.

## How this release was made

Nobody edits this repository by hand. Each release is assembled by a script in the lab's private repository, from an allowlist: it selects files and never rewrites them, and refuses anything secret-shaped or private. It writes [`MANIFEST.json`](MANIFEST.json), which gives every file's SHA-256 and the private commits it came from.

**To check a clone against its release:** `sh check-manifest.sh <digest>`, with the manifest's SHA-256 from the release's commit message or tag, never from the files themselves. It checks that `MANIFEST.json` has that SHA-256, that every file it lists has its SHA-256 and size, and that no other file is there but `.git`. Its last line is `check-manifest.sh: every file matches the manifest, and there is no other`. Each release is one commit, tagged `release-1`, `release-2` and so on; [`CHANGELOG.md`](CHANGELOG.md) lists them. A suggestion here is answered by a change at the source and a new release.

**How to cite a release:** by its number and the SHA-256 of its `MANIFEST.json`, which the release's commit message gives. For example: "AEIIEA record contract, Release 2, manifest `sha256:…`". [`CITATION.cff`](CITATION.cff) gives the rest. Not by this repository's Git commit id: that can change if the repository ever moves to another Git hash format, and the manifest's digest can't.

What this release does not do is in [`LIMITS.md`](LIMITS.md). To report a security problem privately, see [`SECURITY.md`](SECURITY.md); to suggest anything else, [`CONTRIBUTING.md`](CONTRIBUTING.md).
