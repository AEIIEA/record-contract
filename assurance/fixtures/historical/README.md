# Historical records for the acceptance tests (Assurance, registry Q57)

Two real records and their index lines, exported byte for byte from the corpus bucket by the owner's read-only AWS session on 2026-10-12 and filed here unchanged. They are the real cases the reader's acceptance matrix needs (`assurance/HISTORICAL_INSTRUMENTS.md` §9): one made at a commit with no instrument snapshot, one made at the first deployed commit that carried one.

| File | What it is | Bytes | SHA-256 |
|---|---|---|---|
| `symposium-situation-a-school-adopts-social-emotion-8578bb8ae85855d5-2026-10-05T082752220Z.json` | session `sym_2026-10-05T08-25-42-925Z_8578bb8ae85855d5`, `codeCommit` `dae276f9356be68f9ec11814d0c460ab08fbecfb`, no snapshot at that commit | 48,481 | `f3bbd88fa53f4032ef91408c31e6525333579571b17f37a2a8d60e9f92160948` |
| `manifest-2026-10-05-line-8578bb8ae85855d5.jsonl` | its one line from `manifest/symposium_session/2026-10-05.jsonl`, verbatim with its newline | 2,197 | `5d09886c3ca9cbe645149bca2d8b5f959171721d58a42fb4a54014c3931317f2` |
| `symposium-let-h-harmful-capability-knowledge-e-g-i-38a0de3f4b469d25-2026-10-10T171125691Z.json` | session `sym_2026-10-10T17-09-08-522Z_38a0de3f4b469d25`, `codeCommit` `4c20fee6da7042085cb2b376f7c44e3ef44c541a`, snapshot `c386aa73…` at that commit; the first record of 2026-10-10 to carry either deployed snapshot-bearing commit | 45,604 | `e5c861852ed1496ec626b0974bdc87da5ba29aa2b962540037640ba145663a59` |
| `manifest-2026-10-10-line-38a0de3f4b469d25.jsonl` | its one line from `manifest/symposium_session/2026-10-10.jsonl`, verbatim with its newline | 1,751 | `782b5e40e4a144dffa93a6c4c55a8f487a0e38ce9301ef430a0c6e3880a1499a` |

**Checked on receipt, 2026-10-12:** every file's SHA-256 and size equal what the AWS session reported, and each record's SHA-256 equals the `sha256` its index line carries.

**Custody facts, as the AWS session reported them:** the first record's object version `ENmIO80WUyoJcXQvqJULrzDf6uGYCv3z`, LastModified 2026-10-05 08:27:53 GMT; the second's `nORAoLte_WbolyssrJ5RWZo8RsvDFVNi`, LastModified 2026-10-10 17:11:26 GMT. Each version id and LastModified came back with the same download that produced the bytes; each line file is a byte-exact slice of the raw index. Nothing was written to the bucket.

**What these prove and what they do not.** That these bytes match the commitments their index lines carry. Not who wrote them, nor when, nor that nobody with access to the bucket rewrote both: the line and the record live in the same custody.

| `commits-excerpt.json` | not an export: an excerpt of a commit-to-snapshot map naming the three commits the fixture records were made at (`dae276f9…` absent, `4c20fee6…` `c386aa73…`, `37b9952a…` `f26bbaf4…`), so the tests read the same on a working branch, where the verifier carries no map, and on `deploy`, where it carries its own; `shared/assurance/test/resolve.test.js` confirms each entry against the repository's history wherever the clone has it, and against the deploy tree's own map wherever one is present (added 2026-10-12) | | |

| `custody-2026-10-05.json`, `custody-2026-10-10.json` | the custody facts above, in the shape `PORTABLE_BUNDLE_V0_1.md` §5 gives: the object version and LastModified as the AWS session reported them; `fetchedAt` and the index's version left null, since the session did not report them (added 2026-10-12, stage 6) | | |
| `bundle-v0.2/aeiiea-bundle-sym_…_8578bb8ae85855d5/`, `…_38a0de3f4b469d25/` | each record's bundle as the current generator writes it from the record, its line, its custody file and `commits-excerpt.json` (the 2026-10-10 one with `c386aa73…` from the store): 2026-10-05 `partial`, `historical_snapshot_not_committed`, no snapshot carried; 2026-10-10 `pass`. `shared/assurance/test/historical.test.js` reproduces both byte for byte (added 2026-10-12, stage 6) | | |
| `vendor-exit-0.2.sh` | the vendor-exit run for bundle 0.2 (below) | | |

**Rules for this folder.** Nothing here is ever edited. A test that needs a variant makes a copy. Read since 2026-10-12 by `shared/assurance/test/historical.test.js` and `resolve.test.js`, the acceptance cases for profile 0.2.0: the 2026-10-05 record is `partial` (the history proves its code had no snapshot), the 2026-10-10 record passes against its own snapshot `c386aa73…`.

## The vendor-exit run for bundle 0.2

`vendor-exit-0.2.sh <target outside the repository> <deploy commit>` is the successor to the B′ run (`../proving-ground/vendor-exit.sh`, which stays as it was): it refuses any commit that is not deploy-shaped (one whose `shared/assurance` carries the commit-to-snapshot map, which only `promote.sh` writes), exports the verifier with its map and its store of snapshots, and four bundles (the proving ground at 0.2 and at 0.1, 2026-10-10, 2026-10-05) from that commit's own Git tree, compares every exported file's blob hash with the tree, then runs each step with an empty environment and the network denied to the process (the same preload and probe as B′, with the same honest limit: a process denied the network, not a machine with its cable pulled). Steps: the three records, each with its own material; 2026-10-10 handed today's snapshot; the v0.1 bundle under the 0.2.0 verifier; the proving ground under a copy of the verifier with its map removed (what a verifier taken from a working branch is); and the hand procedure of `VERIFY.md` on the partial bundle.

**The recorded run, pinned at the real release: deploy commit `59c51fa8c36497def6632fe7da6dc991548ce609`** (promoted 2026-10-13T00:08:12Z from `c8a4ff00057f69c669bd3c70a42999ec8f4259d9` on the owner's word, after the reader's approval of the repairs; verifier tree `5c6af6ea…`, 29 files, each blob hash equal to the pinned tree's). **The deployed map:** `shared/assurance/history/commits.json`, SHA-256 `fc773ffeffb92375f8d546e0ffa72a18b190fd2b204cf42d1ec79acec1e23d74`, 2,211 commits, heads `35f6e4bb` (the previous deploy) and `c8a4ff00` (the promoted source); regenerated from the repository's history after the promotion with `scripts/assurance-history.js map --check` and found identical, and the invariants check held at every one of those commits. Run 2026-10-13T00:08:25Z, Node 22.22.2, `env -i`, network denied by the preload (probe: "network denied (vendor exit): node:https.get").

| Step | Result at the release |
|---|---|
| 3. the proving ground, v0.2 | `pass`, exit 0; map `pinned-release, loaded`, `sha256:fc773ffe` |
| 4. 2026-10-10, with its own snapshot | `pass`, exit 0 |
| 5. 2026-10-05, no snapshot carried | `partial`, exit 2; instrument and invariants `not_checked`, `historical_snapshot_not_committed` |
| 6. 2026-10-10 handed today's snapshot | `fail`, exit 1; source `snapshot_mismatch`; projection-consistency fails too |
| 7. the proving ground's v0.1 bundle | `pass`, exit 0, declared 0.1/0.1.0, verified under 0.2.0 |
| 8. a copy of the verifier without its map | `unresolved`, exit 3; `archive_coverage_unresolved`; nothing failed |
| 9. the hand procedure on 2026-10-05 | 7 files OK; the same hash twice; `VERIFY.md`: "`partial`, `historical_snapshot_not_committed`" |

What it establishes, and what it does not: a matching snapshot shows consistency with the repository material at the commit the record names; it does not show that that tree ran, who published the record, or when it existed.

**Rehearsal, 2026-10-12, before any promotion of this work.** No deploy commit on GitHub carries the map yet, so the run was pinned at the deploy commit of a dry-run promotion made in a throwaway local copy of the repository (the real `deploy` and this branch, pushed to a local bare origin; nothing reached GitHub). That commit exists only in that copy. The record is the run above, pinned at the real release; the rehearsal below is kept as it happened.

Repeated after the repairs that followed the reader's code read (`assurance/REPLY-2026-10-12-code-read.md`): pinned at `c08aa135a8c7a29086fd77517cfd91e69701f6f9` (the throwaway copy's deploy commit, merging the real `deploy` `35f6e4bb` with this branch at the repairs; verifier tree `615eb271…`, 29 files, each blob hash equal to the pinned tree's; its map: 2,210 commits, `sha256:f5f5bc16…`). Run 2026-10-12T21:53:40Z, Node 22.22.2, `env -i`, network denied by the preload (probe: "network denied (vendor exit): node:https.get"). Each step's result now names the map it was resolved with: steps 3 to 7 `pinned-release, loaded`; step 8 `pinned-release, absent`. The first rehearsal, pinned at `266ebc54…` before the repairs, gave the same verdicts and exits.

| Step | Expected | Result |
|---|---|---|
| 3. the proving ground, v0.2 | `pass` | **as expected.** `pass`, exit 0, declared 0.2/0.2.0 |
| 4. 2026-10-10, with its own snapshot `c386aa73…` | `pass` | **as expected.** `pass`, exit 0 |
| 5. 2026-10-05, no snapshot carried | `partial`, `historical_snapshot_not_committed` | **as expected.** `partial`, exit 2; instrument and invariants `not_checked` with that code, every other check passing |
| 6. 2026-10-10 handed today's snapshot `f26bbaf4…`, checksums regenerated | `fail` at source, `snapshot_mismatch` | **as expected, and one more.** `fail`, exit 1: source `snapshot_mismatch`, instrument and invariants `not_checked` with it; projection-consistency fails too, since `bundle.json` records the resolution and the note of the snapshot it was made with |
| 7. the proving ground's v0.1 bundle under verifier 0.2.0 | `pass`, declared 0.1.0, verified under 0.2.0 | **as expected.** `pass`, exit 0 |
| 8. the proving ground under a copy of the verifier without its map | `unresolved`, never `fail` | **as expected.** `unresolved`, exit 3: source, instrument and invariants `unresolved` with `archive_coverage_unresolved`; nothing failed |
| 9. the hand procedure of `VERIFY.md` on the 2026-10-05 bundle | every file OK; the same hash twice; the label `partial` | **as expected.** 7 files OK; one distinct hash; `VERIFY.md`: "`partial`, `historical_snapshot_not_committed`; the verifier recomputes it and never takes it from here" |
