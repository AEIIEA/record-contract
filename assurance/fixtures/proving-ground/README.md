# The proving-ground record (Assurance Layer, Q57)

One real record, the first made on the D-029 deploy (`9d92b96a`, source `37b9952a`), and its index line, exported byte for byte from the corpus bucket by the owner's read-only AWS session on 2026-10-11 and filed here unchanged.

| File | What it is |
|---|---|
| `symposium-let-s-sherry-…-2026-10-11T151306451Z.json` | the record's exact stored bytes (62,388 bytes, no trailing newline, as the harness writes them) |
| `manifest-2026-10-11-line-534fac0efac34632.jsonl` | the one line for this record from `manifest/symposium_session/2026-10-11.jsonl`, verbatim |
| `instrument-snapshot-at-37b9952a.json` | the repository's instrument snapshot at the record's commit, `symposium/src/instrument-fingerprints.json` as of `37b9952a` (SHA-256 `f26bbaf4…`; byte-identical at the deploy `9d92b96a` and at the commit that filed this copy), the third explicit input to the generator (added 2026-10-11, Phase A) |
| `custody.json` | where and when the bytes were fetched, as the table below records it, in the shape `PORTABLE_BUNDLE_V0_1.md` §5 gives; the fourth input; `locator` null, since this folder is in the repository (added 2026-10-11, Phase A) |
| `bundle/aeiiea-bundle-sym_…_534fac0efac34632/` | the bundle (version 0.1) the generator wrote from the four inputs above with `--generated-at 2026-10-11T18:40:00.000Z` and no generator commit (the commit that holds a file cannot be known before it exists) (added 2026-10-11, Phase A). Frozen since bundle 0.2 (2026-10-12): never regenerated; the current verifier passes it under the frozen 0.1 projection, reporting "declared 0.1.0, verified under 0.2.0" |
| `bundle-v0.2/aeiiea-bundle-sym_…_534fac0efac34632/` | the same record's bundle as the current generator writes it (version 0.2, profile 0.2.0), from the same four inputs and `--map assurance/fixtures/historical/commits-excerpt.json`: resolution `present`, labelled `pass`; `shared/assurance/test/bundle.test.js` reproduces it byte for byte (added 2026-10-12, stage 5 of `assurance/HISTORICAL_INSTRUMENTS.md` §12.8) |
| `vendor-exit.sh` | the B′ run, reproducible (below) |
| `verify-output.json` | what `shared/assurance/bin/aeiiea-verify.js --map assurance/fixtures/historical/commits-excerpt.json` prints for the v0.1 bundle: verdict `pass`, the thirteen checks of verifier 0.2.0 with their codes and reasons, what is established and what is not; `shared/assurance/test/verify.test.js` holds the verifier to it, so any change in a check or its wording shows here (added 2026-10-11, Phase B; regenerated 2026-10-12 with codes, stage 4, and under 0.2.0, stage 5) |

**The check, done by hand before any verifier existed:**

```
sha256sum symposium-let-s-sherry-…-2026-10-11T151306451Z.json
1b050b57c547583c4cb8b7a0ad9527a856a645bb7b46fed4acb71f550c8123df
```

equals the line's `sha256`. A copy with a newline appended hashes to `eae89b2b…` and would fail: the commitment is over the exact bytes.

**Custody facts from the export, recorded for the bundle (these say where the bytes were fetched from, never what the record is):**

| Fact | Value |
|---|---|
| S3 object version id of the record, as returned by the download that produced these bytes | `SBjM6gw38t5iyjrwmCkGVw1rW0VZJyWR` |
| The record's LastModified | 2026-10-11 15:13:07 GMT |
| The index line's own file, SHA-256 (3,935 bytes, the line plus its newline) | `75a77ee6b7427994553aee48f4c677f06c5b151421ba551dc5091f476d6cf959`, checked here after upload |
| The day's index file during the read | its version moved from `YkOkGplw…` (15:15:49) to `sJ6XJwpZ…` (15:18:28) because a batch was adding lines; this record's line is byte-identical in both. Each new record rewrites the day's index whole (Q50 D1, D2); versioning keeps every copy. |

**What this proves and what it does not.** That these bytes match this carried commitment. Not who wrote them, nor when, nor that nobody with access to the bucket rewrote both: the line and the record live in the same custody (`ASSURANCE_LAYER_PROPOSAL.md` §1).

**Rules for this folder.** Nothing here is ever edited. A second record is added beside these, never over them. The files are the input to Phase A (the bundle) and Phase B (the offline verifier), and the fixture their tests read.

## B′: the vendor-exit run (2026-10-11)

`vendor-exit.sh <target outside the repository> <verifier commit>` runs `PORTABLE_BUNDLE_V0_1.md` §9 end to end and is how this record was made; anyone can run it again with the same commit. What it does: exports the verifier (the 14 files of `shared/assurance/` without its tests) and the bundle above **from the named commit's own Git tree**, never from the working tree, compares every exported file's blob hash with that tree and stops on any drift, and records the commit and both tree hashes beside the results; then runs every step with an empty environment (`env -i`: no variable and no credential of any kind reaches the process) and the network denied to the process by a Node preload that fails every socket, lookup, request and fetch, proved by a probe before the first step (`https.get` fails with "network denied" before any packet). **The honest limit:** that is a process denied the network, not a machine with its cable pulled; the owner can repeat steps 2 to 7 on a laptop with the network off from the same two folders, which is the test's final form.

**The recorded run: pinned at commit `dd3ecc4d45ec83e95b59f65c2f307fbb6a4c0f27`** (verifier tree `23cf95c8…`, bundle tree `23dce9b6…`; 14 verifier files, each blob hash equal to the pinned tree's; working tree the same as the pin at the time, reported as information only). Earlier runs the same day: at 16:54Z with the verifier at `26b20771`, copied from the working tree, which the outside reader's cold read of `4da931de` flagged as unable to prove what it tested, so the script was repaired to export from the commit (repair 2); at 17:17Z pinned at `1ccf133c` after repairs 1 to 3, every outcome holding; and the run below, after the reader's recheck asked for one more wording correction in `VERIFY.md` (the hand commands reproduce the central evidence behind three checks, not the checks in their full programmatic form), which changed the bundle's `VERIFY.md` and checksums and so the pin. The repaired script was also run once with a deliberately dirtied working tree against a pin: it reported the difference and tested the pinned bytes regardless, step 3 passing.

| Step (§9) | Expected | Result, run of 2026-10-11T17:36:32Z, Node 22.22.2 |
|---|---|---|
| 3. the untouched bundle | `pass`, profile `symposium-session-assurance` 0.1.0; established names the commitment and the instrument match with the D-029 note; notEstablished names authorship, time and custody integrity | **as expected.** `pass`, exit 0, twelve checks, thirty instrument fields compared (the conditions block's own `conditionHash` recomputed among them). Established: "the record's bytes match the carried commitment sha256:1b050b57…" and "the instrument material of this run matches the snapshot the repository called "D-029, repaired after the cold read of 2026-10-10 (finding 4): …", for every field the snapshot speaks to". Not established: who published the record; when the record existed; that the record and the index line were not rewritten together; an external witness; that the auditor was right, or that anything the record says is true |
| 4. the hand commands of `VERIFY.md` | the same hash twice; the note that the hand check covers three of the twelve checks | **as expected.** `sha256sum -c checksums.sha256`: 8 files OK. `sha256sum record/…json` and the `sha256` in the index line: `1b050b57c547583c4cb8b7a0ad9527a856a645bb7b46fed4acb71f550c8123df` both. `VERIFY.md` says the commands "independently reproduce the central evidence behind three of the twelve verifier checks" and "do not execute those checks in their full programmatic form" |
| 5. one byte of the record altered | `fail` at commitment, both hashes named | **as expected, and one more.** `fail`, exit 1. commitment: "record bytes hash to `sha256:8fa5355c…`, the carried commitment is `sha256:1b050b57…`". Also failing: bundle-integrity ("checksums.sha256 does not match `record/…json`", since the checksum file was not regenerated) and claims ("the bundle claims `contentCommitment` and the commitment check did not pass"). The §7 row "checksums regenerated after a record edit" is the case where commitment fails alone; the test suite covers it |
| 6. one identity field edited in `bundle.json`, checksums regenerated | `fail` at projection-consistency | **as expected, and nothing else.** `fail`, exit 1. The one failing check: projection-consistency, "bundle.json says `record.source` is "elsewhere"; the carried files say "symposium"" |
| 7. the snapshot removed | `fail` at bundle-integrity, "the profile requires `instrument/snapshot.json`" | **as expected.** `fail`, exit 1. bundle-integrity: "the profile requires `instrument/snapshot.json` and it is absent". Also: projection-consistency fails (bundle.json says `assurance.instrumentMatch` is true; the carried files say false), and instrument and invariants report `not_checked` ("`instrument/snapshot.json` is absent"); the other eight checks pass |

Steps 1 and 2 are the copy and the denial described above. The full JSON of each step is what the verifier prints and what `verify-output.json` shows for step 3; the test suite (`shared/assurance/test/verify.test.js`) reproduces steps 3, 5, 6 and 7 as mutated copies and the hand procedure of step 4 as a shell run compared with the tool.
