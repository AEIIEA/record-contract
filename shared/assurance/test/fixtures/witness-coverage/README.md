# The coverage fixture

One synthetic witness over a synthetic inventory that lists a synthetic day's index file holding the real proving-ground record's index line, so the whole record-to-witness chain (Stage 3 step 4) can be shown ending in "covered" on a page and in Node, with committed bytes and no network: the one state the preserved DigiCert witness cannot produce in a session, since the archive's witnessed index file cannot be read from here (the specification's §8: the demonstration over the real archive is recorded as blocked on the owner's permission decision; this fixture is the synthetic positive case).

| File | What it is |
|---|---|
| `manifest-2026-10-11.jsonl` | a synthetic day's index file: one made-up line, then the proving-ground record's real index line (`assurance/fixtures/proving-ground/`), byte for byte |
| `snapshot.txt` | the inventory built by `witness/snapshot.js` `buildSnapshot` over that file at version `v-witnessed` and one more path at `v-other`; its digest is the token's imprint |
| `req.tsq`, `proper.tsr` | the request and the granted token over that digest, made by the fixture generator (`shared/assurance/witness/native/go/cmd/fixtures`), the same generator as the negative fixtures' |
| `root.pem`, `chain.pem` | the throwaway authority's public certificates, this run's; never a key (the repository's hygiene test reads every tracked `.pem`) |
| `manifest.json` | the hashes of every file, the inventory's digest, and the witnessed (path, version, digest) |

The authority is throwaway: made for this fixture and trusted by nothing of ours; a test pins its root in a policy of its own (`authority: fixture`), as the negative fixtures' test does. The files are immutable: every one hashes to `manifest.json`, held by test.
