# Changelog

Each release is one commit, tagged `release-N`, and cited by the SHA-256 of its `MANIFEST.json`, which its commit message and tag give.

## Release 2

- **Added: five checkers written from the case package,** in [`checkers/`](checkers/): two outside the lab, ChatGPT's in Python and Kimi's in Go; three by the lab's review session, in Rust, Go and Python. Each agrees with the lab's checker on all 231 cases. Apache 2.0, with the licence's text in `checkers/LICENSE`.
- **Added: `run-checkers.sh`,** which builds and runs each checker whose toolchain is installed, offline, and says which it skipped: a toolchain older than a checker needs (cargo below 1.78; Go below 1.24, or 1.19 for Kimi's; Python below 3.9 for ChatGPT's) is a skip, with its reason.
- **Added: results.** The README opens with each checker's result through the package's runner, filled by the export from its own run, and [`RESULTS.json`](RESULTS.json) holds the same numbers. A fresh clone reproduces them.
- **Added: `check-manifest.sh`,** which checks a clone against the manifest digest you give it; `CITATION.cff`; and an issue form for a checker that disagrees with the package.
- **Added:** this changelog, `CONTRIBUTING.md`, `LIMITS.md`, a `.gitignore` for the checkers' build leftovers, and a workflow that runs `check.sh` and `run-checkers.sh` on every push and pull request.
- **Changed: the README** names ChatGPT and Kimi, describes the checkers, says which tool does what and how each reports its verdict, adds "Start here" and four worked examples, runs the live example in a temporary folder rather than this repository's, and says what the WebAssembly rebuild test does where Go 1.27.3 is installed and where it is not. `LICENSE.md` and `NOTICE` name the checkers.
- **Errata:** bundles from the site carry a `VERIFY.md` that names the lab's private repository for the lab's checker. Use this repository instead; the site will point here in its next update.
- **Tags:** `release-1` on Release 1's commit, `release-2` on this one.
- **Changed: one test helper of the lab's checker, and its test added.** `shared/assurance/test/_chromium.js` is the helper the witness browser test uses. On a reader's machine `check.sh` could hang there: the helper named no profile, so Chromium could start on the reader's own, locked while that browser is open, and a request still pending when its 90-second limit stopped Chromium never settled. It now starts Chromium with a fresh temporary profile of its own, removed afterwards, and refuses every pending request, with the reason, when Chromium exits, cannot be started or gives no answer within the limit. The new `shared/assurance/test/chromium-helper.test.js` plays a Chromium that exits at once and one that never answers, and checks the profile, each with a stand-in shell script, so it needs no browser (it skips on Windows). The lab's checker itself, its one-file build and its WebAssembly file are unchanged.
- **Unchanged:** the record contract 0.3.0, the case package (`d2149e577e64d17506ef4eee898397b9af62b2a3beb47b529cd4303e01de7194`), the lab's checker `aeiiea-verify` 0.7.0 and `check.sh`: every file of Release 1 but the README, `LICENSE.md`, `NOTICE`, the manifest and that one test helper is byte for byte as it was.

## Release 1 (9 Dec 2026)

The record contract 0.3.0, its 231 conformance cases, and the lab's checker `aeiiea-verify` 0.7.0, with `check.sh`. Manifest `fab9203d4425a8b5bc7b986c58474bcd752990c7366d5d5f0afe8e1cb64732d3`, commit `df07b69a44b6fdbda4de85d183d316b7e5eae6a6`.
