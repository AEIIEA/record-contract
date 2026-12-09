# The package for the two outside checkers

**What it is.** `aeiiea-conformance-0.3.0.tar.gz` is everything an independent checker of the record
contract needs, and nothing of the lab's code. It is stop 5b's outside read (the design session's change of
order, 21 Nov). Two checkers are written from it alone, in two languages, neither JavaScript, by two model
families, and each is run against the same cases. Where one disagrees with ours, whichever is wrong is
fixed: theirs, ours, or a sentence of the spec. A vector is never edited to agree.

**Its fingerprint.** It is in `aeiiea-conformance-0.3.0.tar.gz.sha256`. Both checkers get the same
package, by that fingerprint. Where settling a disagreement changes the spec, a vector or the checker, the
package is built again and both run again on the final one.

## What is in it

What the spec's §8.1 says to hand over, at its paths:
- the contract's text, `assurance/CONTRACT_SPEC_V0_3.md`, as the spec's branch held it at the commit
  `build.js` names;
- `assurance/fixtures/`;
- `shared/assurance/schemas/published/`.

And what makes the run easy:
- every case of §8.3, each with its newest expected result (`cases.json`);
- a runner in Python 3, standard library only (`runner/run.py`);
- the witness policy;
- the licences;
- a list of every file that is not the lab's, with why it may be handed over (`NOT-OURS.md`);
- a manifest of digests.

The pages the checkers read are in `template/`. The spec's copy is in `spec/`. The witness policy's copy is in
`policy/`: the lab's policy as the witness vectors were checked under, put in the package at the lab's
path. Of the files the package is made from, the policy is the only one a sitting writes (it adds its
closing's decision), so the package is made from the copy, and `build.js` holds the lab's file to it: a
closing timestamp run added never moves the package; anything else changed there, the pinned root and
the accepted OID among them, stops the build, and `--check` fails, as it does for a changed vector or
spec copy (23 Nov, after stop 5b's witness commits; the design session, design branch `9a02a090`).

## How it is made, and held

- `node assurance/outside-checkers/build.js` builds it from the tracked files. Its bytes depend only on
  those files: names sorted, one fixed time, no owner.
- `node assurance/outside-checkers/build.js --check` exits 1 unless the committed package is what the tree
  makes now. The gate runs it, so a change to any vector, fixture or schema means building it again.
- `shared/assurance/test/outside-checkers.test.js` unpacks it into an empty folder with `tar`. It checks:
  - that the folder holds exactly its manifest, and every checksum list in it holds;
  - that it names no bucket, account, key, email address or home folder. The only person named is the
    licensor, "DeMar Pitman (AEIIEA)", where a licence is given: the text's §10, `LICENSES/README.md`,
    the two vector folders' `LICENSE-SCOPE.md` and the runner's header. The GitHub account appears only
    in the repository's address, a custody fact of the vectors;
  - that `NOT-OURS.md` lists every file not the lab's, and no other;
  - that the runner, run from that folder with the network pointed nowhere, asks the lab's own checker
    every case (`reference-adapter.js`, not in the package), and every one agrees;
  - that a checker reading one rule otherwise is caught, on that vector alone, check by check.

## Handing it over (the owner)

1. Download `aeiiea-conformance-0.3.0.tar.gz` and its `.sha256` from the branch named in the handover note.
2. Give each outside checker the same file, and this message:

   > This package holds the AEIIEA record contract's text and its conformance vectors. Please write a
   > checker for the contract from this package alone, in a language other than JavaScript, without
   > looking for any other implementation. `README.md` inside says what to do and what to send back;
   > `INTERFACE.md` says how the runner calls your checker. The package's SHA-256 is <the fingerprint>:
   > please check it before you start, and say it in your report.

3. Bring back each one's `report.json`, its source, its language and its model family.
