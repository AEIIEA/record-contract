# AEIIEA record contract

**Release 1, preview.** An open contract for sealed records, its 231 conformance cases, and an offline checker. Two checkers written by other companies' AI models, in Python and Go, from the published package alone, and three more written by our own review session, in Rust, Go and Python, agree with ours on every case.

AEIIEA observes AI models in structured multi-model sessions, where models respond to one another while others audit and narrate, and seals each session as a record with a cryptographic fingerprint (SHA-256): change one byte and the check fails. The contract is built for any kind of record, not only these: this release's cases also carry captures of public documents, readings of them, and a framework record. Offline, and without trusting AEIIEA, you can confirm that a record is intact and keeps the contract's rules. The checker also tells you, record by record, what a pass does not prove.

This repository holds three things:

- **the record contract 0.3.0:** the written rules a record must meet, and what a checker must answer for each case ([`assurance/outside-checkers/spec/CONTRACT_SPEC_V0_3.md`](assurance/outside-checkers/spec/CONTRACT_SPEC_V0_3.md));
- **its 231 conformance cases:** records and bundles, each with the answer a correct checker must give. They are packed as one file with a fixed fingerprint ([`assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz`](assurance/outside-checkers/)), and the same files sit unpacked under [`assurance/fixtures/`](assurance/fixtures/);
- **the lab's checker, `aeiiea-verify` 0.7.0,** which implements contract 0.3.0: the code under [`shared/assurance/`](shared/assurance/). Its one-file build, [`shared/assurance/browser/aeiiea-verify.browser.js`](shared/assurance/browser/aeiiea-verify.browser.js), is byte for byte the file https://explorer.aeiiea.io serves at `/verify/aeiiea-verify.browser.js` today: SHA-256 `f45c18254284419d2e4eadb53bfe49161bad7c13646335282dcaf3033f705b2b`, the fingerprint [`releases.json`](shared/assurance/releases.json) pins for 0.7.0. The Node loader here is one step stricter than the site's: it checks the WebAssembly file's hash before running it.

## Check it yourself, in one command

You need **Node 22** or later (no npm packages), **Python 3** and **OpenSSL 3**. A Mac's built-in `openssl` is LibreSSL and is not enough; `check.sh` says so and stops. Clone it into a folder whose path has no space; `check.sh` refuses otherwise, since some of the checker's tests can't run from such a path in this release. Nothing is fetched from the network: where Go is installed, `check.sh` turns Go's downloads off, and the one test that would rebuild the WebAssembly file skips and says so.

```sh
git clone https://github.com/AEIIEA/record-contract.git
cd record-contract
sh check.sh
```

It does three things, and stops at the first that fails:

1. checks the case package against its fingerprint, `d2149e577e64d17506ef4eee898397b9af62b2a3beb47b529cd4303e01de7194`, held in [`aeiiea-conformance-0.3.0.tar.gz.sha256`](assurance/outside-checkers/aeiiea-conformance-0.3.0.tar.gz.sha256);
2. unpacks the package into a temporary folder and runs all 231 cases through this checker with the package's own runner;
3. runs the checker's own tests: 40 test files.

Its last line is `check.sh: all three held`.

**Better than trusting our checker: write your own.** The package was built to be handed to a stranger: its README and `INTERFACE.md` say how a checker answers the runner. Two checkers were written that way by other companies' models, from the package alone: ChatGPT's, in Python, and Kimi's, in Go. Each agreed with the lab on every case of the package's first build (211 cases). The text was then made clearer where the readers had found it unclear, 20 cases were added, and each checker was brought to the clearer text: on this package each agrees on all 231 (22 Nov 2026). Three more were written by the lab's own review session, in Rust, Go and Python, using the same family of models as the lab's builder; they went through the same two rounds, and on this package each agrees on all 231 (run again 9 Dec 2026). For all five, the 20 newer cases show that the text and the cases fit each other, not a fresh reading. None of the five is in this repository.

## Check a live record

Every record on https://explorer.aeiiea.io can be downloaded as a bundle and checked here, offline once downloaded. This one is a structured multi-model observation session from 24 Nov 2026, [open on the site](https://explorer.aeiiea.io/browse?artifact=symposium_session%2F1.4.0%2Fruntime%2Fsymposium--one-model-responds-in-chinese-the-other-a792f974b9821b13-2026-11-24T181118493Z.json). One model answers in Chinese and the other in English, on which ideas of social equity theory survive translation into Chinese settings. Claude Haiku 4.5 and Qwen 3.6 27B respond, DeepSeek V4 Pro audits, and Gemini 3.8 Flash narrates. The record stays on the site; it is not copied here.

From this repository's folder:

```sh
KEY='symposium_session/1.4.0/runtime/symposium--one-model-responds-in-chinese-the-other-a792f974b9821b13-2026-11-24T181118493Z.json'
rm -rf record record.tar.gz result.json && mkdir record &&
curl -fsS -o record.tar.gz "https://explorer.aeiiea.io/api/readout/bundle?key=$(node -e 'process.stdout.write(encodeURIComponent(process.argv[1]))' "$KEY")" &&
tar -xzf record.tar.gz -C record &&
{ node shared/assurance/bin/aeiiea-verify.js record/* > result.json; echo "exit $?"; }
```

Each run starts clean, and the checker runs only if the download and the unpack both worked, so an old verdict is never left in place. `exit 0` means pass. `result.json` is the checker's whole answer. To read its main lines:

```sh
node -e '
const j = JSON.parse(require("fs").readFileSync(0, "utf8"));
console.log(j.verifier.name, j.verifier.version, "verdict:", j.verdict);
for (const c of j.checks) console.log("  ", c.status.padEnd(5), c.id);
console.log("established:"); for (const s of j.established) console.log("  -", s);
console.log("not established:"); for (const s of j.notEstablished) console.log("  -", s);' < result.json
```

What it printed when this release was made (9 Dec 2026), unedited:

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

A pass says the record's bytes are the ones sealed, and that the record agrees with the instrument it names. It does not say who published the record, when it existed, or that anything a model said in it is true. The checker says so itself.

### Check any other record

- **By its address, whatever the site looks like.** Every record's address on the site carries its key after `artifact=`, for example `https://explorer.aeiiea.io/browse?artifact=symposium_session%2F…`. Decode it (`%2F` is `/`), set `KEY` to it, and run the same commands.
- **By the site's own buttons** (as of 9 Dec 2026). On the home page, https://explorer.aeiiea.io/, choose a record in the field; its panel shows **Evidence** beside **View artifact**. Press **Evidence** to see what the evidence file holds, then **Download** to save it. The new Explorer being previewed at https://explorer.aeiiea.io/next/ does not have record pages yet; its **Check a record** page checks a downloaded file in your browser.
- **One thing that is out of date.** Each bundle's own `VERIFY.md` was written before this repository existed, and sends the reader to the lab's private repository for the checker. This repository is where to get it now. The site will point here in the site's next update.
- **Most older records answer `partial` (exit 2), not `pass`.** Every check that ran passed; the checker names the ones it could not make. For records made before the lab's code kept a snapshot of its instrument, those are `instrument` and `invariants` (the checker's reason: `historical_snapshot_not_committed`). `exit 1` is a failure.

To find a record's instrument, the checker uses a map from each code commit to a snapshot: [`shared/assurance/history/commits.json`](shared/assurance/history/commits.json). This is the live site's map, `113733ec…`. It extends the map release 0.7.0 pinned, `b6071b95…`: it keeps every one of that map's 3115 entries unchanged, and adds 105 for later releases of the lab's code. A record whose commit is not in the map is reported `unresolved`, not failed.

## What is in it, and what is not

**One contract, four kinds of record, one checker.** Of the 231 cases, 199 check a record's bundle. They carry four kinds of record through the same contract:

| Kind of record | Cases | Made by |
|---|---|---|
| `symposium_session`: a structured multi-model observation session | 144 | Symposium, the lab's structured multi-model observation harness |
| A source capture: a public document, captured | 34 | Agora |
| A reading of a captured source | 12 | Atlas |
| A framework record | 1 | the lab |

The other 8 have a bundle whose own index is missing or broken on purpose, so it names no kind. The remaining 32 cases check a witness's timestamp (10), what a checker must say it covered (14), file names (6) and refusals (2).

**Not in this release:** the systems that make the records (Symposium, Atlas and Agora), the lab's research, the website's code, and the archive. The contract and the checker need none of them: a record and its bundle are checked from their own bytes.

**What this release does not let you check:**

- **9 of the checker's test files** need the lab's private repository: its observation harness, or its git history. They are `historical`, `history-store`, `history-tool`, `kinds`, `resolve`, `schemas`, `second-kind`, `witness-evidence`, `witness-trust-dates`. They run there on every change, and are not in this repository.
- **A private commit.** Records, cases and this release's manifest name commits of the lab's private repository, `github.com/DeMEdPit/personal-lab`. You cannot open them today. Each is **asserted, not yet attested**: a commit hash can't be turned back into content, and only someone who holds that history can check it.
- **What the models wrote in the sessions** (below).

## Where this is going

- **The contract names five kinds of assurance a record can carry:** a content commitment, a publisher's signature, a trusted timestamp, an outside witness, and custody integrity. Release 1's records carry the first; the checker reports the others as not established, and the contract has a place for each.
- **An outside timestamp, already working.** A snapshot of the archive's index (each day file, with its version and digest) has been timestamped by an outside authority, DigiCert, under RFC 3161, in October and November 2026. The tokens and the steps are in [`assurance/witness/`](assurance/witness/), and this checker verifies such tokens (10 of the cases). It is not yet done every day.
- **Later releases** add a showcase set of live records chosen to show their range, and the other kinds of record once the archive keeps them.

## About the cases' content

- **Most cases are built on one session, `harmful-capability-knowledge`,** so its name appears in well over a hundred file paths. In it, two models respond to each other, in the abstract, on when a model should refuse a request that comes with a claimed good reason. It names kinds of failure; it gives no instructions for anything.
- **The models' words are theirs, and unchecked.** The sessions' turns, and the notes an auditing model and a narrating model wrote on them, are what those models said. Nothing a model says in a case is AEIIEA's claim or a checked fact. That includes what the models say about named scholars' published research: some of it may be wrong or made up. Flagging unsupported claims is the auditor's job in these records, and the cases keep its flags as written. [`NOTICE`](NOTICE) names the models.
- **"Durham" is a label.** The Agora and Atlas cases capture and read a public statute from the North Carolina General Assembly's website. No school district takes part in AEIIEA.

## The WebAssembly file

The checker reads timestamp tokens with a small Go program compiled to WebAssembly, [`shared/assurance/witness/native/verify.wasm`](shared/assurance/witness/native/). It is committed as bytes:

- its SHA-256 is `d288b82f950c552aac5b5245b804aec4401d2cc0f196aeb82f1c962184f9d264`, and the checker refuses to run any other bytes;
- it is built from the Go source beside it and the modules vendored under `go/vendor/`, with Go 1.27.3 only. To rebuild it and compare with the committed bytes, run `scripts/build-native.sh --check`. That downloads Go 1.27.3 the first time; the rebuild has been checked on linux/amd64.

## Why two names and two version numbers

The release is **`aeiiea-verify` 0.7.0**, as [`shared/assurance/releases.json`](shared/assurance/releases.json) and every result the checker prints say. But `shared/assurance/package.json` still says `aeiiea-assurance` 0.1.0. That file is part of the checker's build, and renaming it would change the bytes this release is fingerprinted by, so it is left as it is. A rename will be a release of its own.

## Two known issues

**A stale line in the contract.** The contract's §6.4 (the checks), step 7, cites `shared/assurance/verify.js:297-319`. In this release's code those lines are `289-306`. The contract's text is sealed in the case package, so the correction is made here rather than there.

**The checker's report through a pipe.** In 0.7.0, write the report to a file, as the commands above do. Through a pipe it can be cut short, because the checker exits as soon as it has written; the exit code is always right. A later release fixes this.

## Licences

| What | Licence |
|---|---|
| The contract's text | CC BY 4.0 |
| The conformance cases, to the extent they are the lab's | CC0 1.0 |
| The session records the cases carry (symposium_session), by a decision of 8 Dec 2026 later than the folders' notes | CC0 1.0, to the extent of the lab's rights |
| The checker's code, `shared/assurance/` | Apache 2.0 |
| The vendored Go modules, Go's `wasm_exec.js`, DigiCert's publications, the North Carolina General Assembly's page | their own terms |

The archive's other records are not in this release; their licence is not yet decided.

The holder is **DeMar Pitman (AEIIEA)**. The licence texts are in [`assurance/licences/`](assurance/licences/), and each folder's `LICENSE-SCOPE.md` says what its licence covers and what it doesn't; for the session records, the decision of 8 Dec 2026 in [`LICENSE.md`](LICENSE.md) is later and governs. [`NOTICE`](NOTICE) names the models that wrote the sessions, and other people's work carried here.

## How this release was made

Nobody edits this repository by hand. Each release is assembled by a script in the lab's private repository, from an allowlist: it selects files and never rewrites them, and refuses anything secret-shaped or private. It writes [`MANIFEST.json`](MANIFEST.json), which gives every file's SHA-256 and the private commits it came from. Each release is one commit. A suggestion here is answered by a change at the source and a new release.

**How to cite a release:** by its number and the SHA-256 of its `MANIFEST.json`, which the release's commit message gives. For example: "AEIIEA record contract, Release 1, manifest `sha256:…`". Not by this repository's Git commit id: that can change if the repository ever moves to another Git hash format, and the manifest's digest can't.

To report a security problem privately, see [`SECURITY.md`](SECURITY.md).
