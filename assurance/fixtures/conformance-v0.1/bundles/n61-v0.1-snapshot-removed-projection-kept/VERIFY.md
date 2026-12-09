# Verify this bundle

This folder carries one AEIIEA record, the index line that seals it, and what a verifier needs to check them. Nothing here needs a network, an AWS account or a page of ours.

| What | Where |
|---|---|
| The record, its exact stored bytes | `record/symposium-let-s-sherry-a-black-first-grade-student-534fac0efac34632-2026-10-11T151306451Z.json` |
| The index line that seals it, verbatim | `index/2026-10-11.line.jsonl` |
| The commitment the line carries | `sha256:1b050b57c547583c4cb8b7a0ad9527a856a645bb7b46fed4acb71f550c8123df` |
| The verification profile | `symposium-session-assurance` 0.1.0 |

## By hand, with `sha256sum` alone

These commands independently reproduce the central evidence behind three of the twelve verifier checks (bundle-integrity, commitment and identity), with no software of ours. They do not execute those checks in their full programmatic form: the verifier also checks the bundle version, that the manifest names every file and nothing else, that the files the profile requires are present, and that the line parses and its fields are well formed.

1. The files carried agree with the checksum manifest carried beside them: every file hashes to what `checksums.sha256` says. The manifest lives in this same folder, so this guards against accident and damage in transit, not against someone who edits a file and regenerates the manifest; the record's own commitment, next, is carried apart from the record, in the index line.

```sh
sha256sum -c checksums.sha256
```

2. The record's bytes match the carried commitment: the two hex strings these print must be the same.

```sh
sha256sum record/symposium-let-s-sherry-a-black-first-grade-student-534fac0efac34632-2026-10-11T151306451Z.json
grep -o '"sha256":"sha256:[0-9a-f]*"' index/2026-10-11.line.jsonl
```

3. The identity fields agree: open both files and compare `artifactType`, `schemaVersion`, `sessionId`, `source`, `origin`, `intent` and `createdBy`.

## What the hand check establishes, and what it does not

A match establishes two things, each exactly: that the files currently carried agree with the checksum manifest currently carried; and that these record bytes are the bytes the index line committed to. Neither is proof against whoever could rewrite the folder: the manifest lives in the same folder, and the record and the line were kept by AEIIEA in one custody, so a match shows that they agree with each other. It does not establish who wrote the record, when it existed, or that the record and the line were not rewritten together. The hand check reproduces the evidence behind three checks without their full programmatic form, and does not run the key reconstruction, the projection check of `bundle.json`, the schemas, the instrument comparison against `instrument/snapshot.json`, or the claims check. `bundle.json` is a derived view for readers; the verifier recomputes it and never trusts it.

## With the verifier (all twelve checks)

Obtain the verifier separately, before disconnecting: the files of `shared/assurance/` in the AEIIEA repository at a named commit, with their checksums. Then, with the network off:

```sh
node <path to shared/assurance>/bin/aeiiea-verify.js <this folder>
```

It prints one JSON object: `verdict` (pass, partial or fail), every check with its reason, what is established and what is not. It refuses a URL: offline only.
