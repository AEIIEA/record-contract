# The core sitting's conformance vectors

**Status:** vectors added by the core sitting (`explorer/docs/build-2026-10/core-sitting/`), from step 2 on,
for the spec's next draft to take in. They sit beside `../conformance-v0.1/`, which is kept byte for byte as
the spec branch made it (draft 0.2): its own rule is that a new draft adds vectors and changes none.

**What a vector here is.** The same form as `../conformance-v0.1/vectors.json`, read the same way, with
three more members:
- `decided`: the known gap (the spec's G-number) whose fix in the sitting the vector tests;
- `rule`: the rule the expected result follows, in a sentence;
- `supersedes`, on some: a v0.1 vector whose result the sitting changed. The new vector names the same
  bundle and gives the result decided now; the v0.1 vector stays as it was, the record of what the
  reference did before. The gate checks a superseded v0.1 vector against its replacement's expected
  result (`shared/assurance/test/conformance-vectors.test.js`).

**How the expected results were made.** From the rule each vector tests, not from the reference's output
(the spec's G22); the reference is then held to them. Each bundle was also checked against the code as it
stood before its fix, which gave another result: so each vector tells the two apart, but `s56` and `s59` to `s85` (below).

**How the bundles were made.** By `make.js`, from a committed fixture bundle with one change, as each
vector's `mutation` says; from stop 4, `s20` to `s26` (G23, the links, and the kinds checked by the core
alone) have no base: their records, a browser receipt that kept three originals, a refusal that kept none
and a reading drawn from three receipts, are made up in `make.js` and say so in their own words, and each
bundle is the generator's from them, with one change after where its `mutation` says so; `s27` to `s31` are
the Durham pair, real: G.S. 115C-242's page (`../durham/`, checked by its fingerprint) and Atlas/Agora's
pilot drafts of its receipt and of the reading of its 1.5-mile clause, re-made in the sealed shape. Their
records declare contract 0.2.0; links are the contract's from 0.3.0 (the design session, 15 Nov), so `s32`
to `s43` are `s20` to `s31` made again by the same code, every record declaring 0.3.0, each with its
predecessor's result: each supersedes its predecessor, which stays as made, its bundle held to the result
it gives now (`supersededNow`: check 8 failing, `relations_need_newer_contract`, where it carries links).
`s44` and `s45` declare versions the checker doesn't know, 0.4.0 and 1.0.0: each at most partial, check 8
not checked, `contract_unknown`. `s46` (stop 5a, unit 1) states a target not carried once. `s47` to `s51`
(stop 5a, unit 3, G4) are the debate's `1.4.0`: the base record sealed again at 1.4.0, declaring 0.3.0 and
named by its seal and its own `exportedAt`; without `contractVersion` (schema fails); with a link, in format
0.3; sealed before midnight and filed after; and named by the session's rule (check 5 fails). `s52` to
`s58` (stop 5b, unit 1) are G27's removal and G32, the first rows of the spec's §8.5: `s52` to `s55` name
the bundles of p14, p11, p13 and p15 as committed and supersede their `expectedWithoutMap` alone (with no
map, check 6 is `not_checked`, `resolution_not_covered`; with it nothing moves); `s56` edits
`bundle.json`'s `record.source`, a member that doesn't rest on the resolution, so check 6 fails with the
map and without; `s57` names s49's bundle, format 0.3, checked with no map (check 6 `not_checked`, where
0.6.0 failed it); `s58` puts the byte FF in one path of the checksum list (`checksums_unreadable`). `s56`
is the one vector here on which 0.6.0 gives the same result: it holds that step 5 still compares every
other member. `s59` to `s85` (stop 5b, unit 2) are the rest of §8.5's first group, rules the checker
already keeps, each made from its rule: a link not of its form, of an unknown type, with a target of
two members, or the same pair twice; links in a format 0.2 bundle; `notCarried` six ways; a carried file
deeper than `linked/<hex>` or named in upper-case hex; a later link's failure outranking one not carried;
`contract_unknown` outranking `link_not_carried`; the contract versions `0.03.0`, the number `0.3` and
`v0.3.0`; check 9's own-key order (G33); the checksum list in UTF-16 order, and with CR LF; the slug's
ASCII letters; three sealed times that are not real instants; a slug field that is not text; and a 1.4.0
debate declaring 0.2.0, passing. They have no "before": 0.6.0 gives each the same result. They are here
so that a checker written in another language agrees, or shows where it reads a rule otherwise. `s86` and `s87`
(stop 5b, unit 5) were kept from the fuzz test: changed, but still consistent and valid, so each passes.
`s86` is the base's `bundle.json` in another layout, which is compared as a value, never as text; `s87` is
s32's receipt with its own words changed, sealed and bundled again.
Bundle.json, VERIFY.md and checksums.sha256 regenerated by the lab's own generator
where it says so, with the base's own `generatedAt` and generator commit. `make.js` never rewrites a bundle
already here; `node assurance/fixtures/conformance-sitting/make.js --check` says whether today's code would
make the same bytes.

| Path | What it is |
|---|---|
| `vectors.json` | every vector of the sitting, with its expected result |
| `bundles/s…` | each vector's bundle folder |
| `make.js` | how each bundle was made |
| `checksums.sha256` | the SHA-256 of every other file here: `sha256sum -c checksums.sha256`, from this folder |
