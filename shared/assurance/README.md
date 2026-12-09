# The Assurance Layer (bundle 0.2, verifier 0.2.0)

One record of the archive, packed into a folder that carries what a check needs and nothing it does not, and a verifier that reads only the folder and its own files, with the network unplugged, and says pass, partial, unresolved or fail with its reasons. Design: `assurance/PORTABLE_BUNDLE_V0_1.md` (the bundle and the checks), `assurance/IMPLEMENTATION_GATES.md` (what is built when), `assurance/HISTORICAL_INSTRUMENTS.md` (a record verified against the instrument it was made with: bundle 0.2, profile 0.2.0); registry Q57.

No dependencies. No network. No storage code: the generator takes explicit local inputs and the verifier takes a folder.

## The generator (Phase A)

```sh
node shared/assurance/bin/aeiiea-bundle.js \
  --record <the record file> --index <its one index line, as a .jsonl file> \
  [--snapshot <symposium/src/instrument-fingerprints.json at the record's commit, only when that commit had one>] \
  --custody <custody.json: where and when the bytes were fetched> \
  --out <a directory> [--generated-at <ISO date-time>] [--generator-commit <40 hex>] [--map <commits.json>]
```

It writes `aeiiea-bundle-<record id>/` with `bundle.json` (a derived view, never a source, labelled with the resolution of the record's instrument and the verdict that resolution gives), the record's exact bytes, the index line verbatim, the instrument snapshot when the record's commit had one, the two schemas, `provenance/custody.json`, `checksums.sha256` in `sha256sum`'s form, and `VERIFY.md`, the hand procedure. Its own metadata is an allowlist (`generatedAt`, the tool and its version, the commit the caller gives). The custody locator is dropped unless asked for, and never written inside a git work tree.

The committed examples: `assurance/fixtures/proving-ground/bundle-v0.2/`, made from the proving-ground record with `--generated-at 2026-10-11T18:40:00.000Z` and the map excerpt, which the test suite reproduces byte for byte; and `bundle/`, the v0.1 bundle as made on 2026-10-11, frozen and never regenerated, which the current verifier still passes under the frozen 0.1 projection.

**Which instrument a record was made with** (`resolve.js`): the record names its code commit; the commit-to-snapshot map says whether that commit had an instrument snapshot and which; the bundle carries the snapshot or not. One of eight states follows, and with it the `source` check's result. The map is `history/commits.json`, which `symposium/scripts/promote.sh` writes into each promotion commit on `deploy` (nowhere else) over every commit reachable from the promotion's two parents; the snapshots it names are kept by content in `history/snapshots/`. The map shows which snapshot a commit had; it does not show that the process that made a record ran that commit. No timestamp enters the resolution.

## The verifier (Phase B)

```sh
node shared/assurance/bin/aeiiea-verify.js [--map <commits.json>] <bundle folder>
```

Reads the folder and its own files (its schemas and its map) and nothing else; refuses a URL ("offline only: give me a folder"). Nine core checks for every record, in order: bundle-integrity, record-bytes, commitment, identity, key, projection-consistency, schema, references, claims. A record whose type has no profile then gets a `profile` check, `not_checked` with `profile_missing`, so it never passes unqualified. Otherwise the checks of the profile selected from the record's own `artifactType`: for `symposium_session`, the `symposium-session-assurance` 0.2.0 profile adds source (the resolution above), instrument and invariants (run only against a snapshot resolved `present`), and run. Every value is recomputed from the carried files and the verifier's map; `bundle.json` is compared to the projection frozen for the version it declares (0.1 or 0.2) and fails on any difference, so an edited `bundle.json` cannot pass and cannot choose a weaker profile; where today's profile derives a format 0.2 `bundle.json` otherwise, the derivations the profile was released with (`profiles/frozen/`, one for each released version, each pinned by its bytes' SHA-256 and never edited) are tried, and only one that reproduces it exactly excuses the difference, each member it differs in said in the result's `history`, the verdict still today's checks' (F-28 step 1b; stop 3); the values only the map can decide are left uncompared, and said so, when the map does not cover the record's commit. Every result carries a `status` and a stable `code` from `lib/result.js` beside its reason, and the result names the map it was resolved with (`map`: `pinned-release` or `explicit-override`, loaded or not, the SHA-256 of its bytes). The record's commit must be 40 lowercase hexadecimal characters or `null` (the disclosed gap, at most partial, with no snapshot carried); absent or anything else fails. Output: one JSON object with `verdict` (fail if any check fails; else unresolved if any is unresolved; else partial if any is not checked; else pass), the checks, `established` and `notEstablished` rendered from the results, the declared bundle version and profile beside the ones used, the assurance flags as declared and as evaluated, and the custody facts reported. Exit 0 pass, 2 partial, 3 unresolved, 1 fail, 64 refused.

**Where to get the verifier:** from a commit of the `deploy` branch, which alone carries the map; a verifier taken from a working branch reports every record that names a commit `unresolved`. `--map` uses a map you give instead, for instance one regenerated from the repository's history with `node scripts/assurance-history.js map`.

When it passes, the verifier establishes two things: that the record's bytes match the carried commitment, and that the record's instrument material matches the carried snapshot for every field the snapshot speaks to. It never claims who published the record, when it existed, that an outside witness saw it, or that the record and the line were not rewritten together in the one custody that held them. The committed output for the fixture: `assurance/fixtures/proving-ground/verify-output.json`.

## The exporter (toward the Readout and the Explorer)

`export.js`: `exportBundle({ source, materials, key, … })` gathers one record's inputs from a read-only source, builds the bundle, verifies it in memory and returns `{ built, verification, custody }`. Generic for every type, since storage is one contract: the record's index line is found verbatim on the filename's day or the day either side, the bytes are read exactly with the custody facts of the read, and the selected profile's material comes from providers the caller passes in (`materials['instrument/snapshot.json']`), which may carry bytes, carry nothing by design (the resolution says why), or report the material unavailable (the export is refused). Only a bundle that verifies here as `pass` or `partial` is handed out, labelled with its verdict and codes; a `fail` or `unresolved` one is refused with the checks named, unless the caller asks for it. It reads nothing itself; the Explorer supplies the source over its StorageReader (`explorer/src/assurance-source.js`), and chooses the Symposium snapshot by the record's own commit from the commit-to-snapshot map and the store of committed snapshots (since 2026-10-12, stage 6; before, it offered every record the snapshot the deployment carried).

## Files

| File | What |
|---|---|
| `kernel.js` | the derived kernel object, frozen per bundle version (0.1 as made, 0.2 with the resolution), shared by the generator and the verifier's projection check |
| `profiles/frozen/` | each released profile's derivation of `bundle.json`, by the format it wrote and the version it stated, frozen: `symposium-session-assurance` 0.1.0 (format 0.1) and 0.2.0 (format 0.2); pinned by their bytes in `test/frozen-derivations.test.js`, added only when a profile is released, never edited |
| `resolve.js` | which instrument a record was made with: the pinned map's format, the eight resolution states, and the `source` check's result for each |
| `history/` | `snapshots/`, every committed version of the instrument snapshot by SHA-256 (on every branch); `commits.json`, the commit-to-snapshot map (on `deploy` only, written by `promote.sh`) |
| `bundle.js` | the generator: `buildBundle(inputs)` and `writeBundle(inputs, outRoot)` |
| `verify.js` | the verifier: `verifyBundle(folder)` and `verifyFiles(map)`, the nine core checks, the profile dispatch, the rendering |
| `export.js` | the exporter: `exportBundle(…)` over a read-only source and material providers |
| `bin/aeiiea-bundle.js`, `bin/aeiiea-verify.js` | the two commands |
| `profiles/registry.js` | artifact type → verification profile; the selection is made from the record's type inside the sealed bytes, never from a label in `bundle.json` |
| `profiles/symposium-session-assurance.js` | the profile for `symposium_session`, version 0.2.0; its invariants declared as data (marker, required field, producer), held to the producer at every commit by `scripts/assurance-history.js invariants` |
| `schemas/` | the envelope and index-line schemas a bundle carries, bound by test to the harness's write-time rules |
| `lib/result.js` | the four statuses, the fixed vocabulary of result codes (each allowed only with the statuses it names) and the verdict rule |
| `lib/hash.js`, `lib/compare.js`, `lib/json-schema-subset.js` | SHA-256 and the checksum manifest; structural comparison naming the first differing leaf; a small JSON Schema evaluator that refuses keywords it does not know |
| `lib/untar.js` | a tar reader on `Uint8Array` alone, the counterpart of `lib/tar.js`, for the browser copy: the dropped bundle, gunzipped by the page, becomes the Map the verifier takes; reads what `tar.js` and a visitor's own `tar` write, refuses the rest |
| `lib/sha256.js` | SHA-256 in plain JavaScript, synchronous, importing nothing, for the verifier's browser copy (roadmap Phase 1B); held equal to `node:crypto` by `test/sha256.test.js`; the verifier under Node keeps `lib/hash.js` |
| `browser/build.js`, `browser/aeiiea-verify.browser.js` | the verifier's browser copy (roadmap Phase 1B): one generated file that wraps `verify.js`, `kernel.js`, `resolve.js`, the profiles and `lib/` unchanged and supplies what Node did (SHA-256 from `lib/sha256.js`, the two schemas embedded, the pinned map the page installs, a small `Buffer`); regenerated by `node shared/assurance/browser/build.js` and committed; `test/browser-build.test.js` fails while it is stale, `test/browser-equivalence.test.js` holds it equal to the command line on every fixture bundle |
| `test/` | the suite; `scripts/verify.sh` runs it as the `assurance` suite |

Run the suite from this folder with `npm test`, or the whole repository's gate with `scripts/verify.sh` from the root.
