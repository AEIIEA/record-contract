# Known limits

What this release does not do, what or who covers it today, and what is planned. Beside [`SECURITY.md`](SECURITY.md); kept factual, and changed only by a release.

## What a pass does not establish

The lab's checker says these itself, on every record it checks, under "not established":

| Not established | Covered today by | Planned |
|---|---|---|
| **Who published the record:** no publisher signature is carried | Nobody yet: a record is AEIIEA's by where it is served | The contract has a place for a publisher's signature; not in this version |
| **When the record existed:** no trusted timestamp is carried on the record | Partly: a snapshot of the archive's index has been timestamped by DigiCert (RFC 3161), in October and November 2026; not every day yet | A daily outside timestamp of the index |
| **That the record and its index line were not rewritten together:** both are kept by AEIIEA, in one custody | Nobody yet. This is why the README does not call the records tamper-evident | The contract has a place for custody integrity |
| **An outside witness to the record itself** | The index snapshot's timestamp above, not the record | The contract has a place for it |
| **That the auditor was right, or that anything a record says is true** | The reader. The models' words are theirs and unchecked | Not a checker's job |

The contract lists five kinds of assurance a record can carry; in this version only the first, the content commitment (a SHA-256 of the record's bytes), may be claimed.

## Practical limits of this release

- **Most older records answer `partial`,** not `pass`: records made before the lab's code kept a snapshot of its instrument cannot have `instrument` and `invariants` checked (`historical_snapshot_not_committed`).
- **9 of the lab checker's test files** need the lab's private repository and are not here: `historical`, `history-store`, `history-tool`, `kinds`, `resolve`, `schemas`, `second-kind`, `witness-evidence`, `witness-trust-dates`.
- **A private commit named in a record or the manifest** is asserted, not yet attested: it is in the lab's private repository.
- **A folder path with a space:** `check.sh` and `run-checkers.sh` refuse it, since some tests cannot run from one.
- **The checker's report through a pipe** can be cut short in 0.7.0; write it to a file. The exit code is always right.
- **The WebAssembly reader is built with Go 1.27.3.** The Go team's scanner reports GO-2026-7038 in Go's JSON decoding below 1.27.5. A move of the reader to Go 1.27.5 is its own small release, planned before 31 Jan 2027, since it changes the file the live site serves.
- **The five checkers' Go builds:** build with Go 1.27.5 or later for any use beyond the check (`checkers/go/README.md`, `checkers/outside/kimi-go/README.md`).
- **The lowest toolchains, tried on 16 Dec 2026:** cargo 1.78 for the Rust checker (1.77 cannot read its lock file); Go 1.24 for the review session's Go checker; Go 1.19 for Kimi's, as its `go.mod` says; Python 3.9 for ChatGPT's (3.8 lacks `str.removeprefix`, and 8 cases then disagree; the review session's Python checker and the package's runner run on 3.8). `run-checkers.sh` skips a checker whose toolchain is older, and says why. The lowest Node is not established; only the versions named in each README were tried.

## Audit status

Each release is read before it is published by the lab's own review session, which rebuilds the export and audits one manifest digest, and by at least one outside reader: an AI model of another family than the lab's, given the candidate by the owner. No independent security audit has been made.
