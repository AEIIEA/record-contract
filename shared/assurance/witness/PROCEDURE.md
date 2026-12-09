# The witness: preservation and reference verification (Stage 2A, 2026-10-14; revised after the reader's cold read of 2A and the recheck of its repairs)

The procedure for one snapshot, one authority, one proof, as draft 2 of the plan lays it out (`assurance/PLAN-2026-10-14-witness-step-2.md` §4c, §5b, §6). Nothing here contacts an authority: the request is built locally and the submission is a separate, hand-run step that exists only at Stage 2B, on the owner's word. The reference verifier is OpenSSL's timestamp command (`openssl ts`), a maintained tool, not code of ours; native verification in Node is Stage 3's and is measured against this.

Tried end to end on 2026-10-14 with a throwaway local authority made for the purpose (its key, certificate and token live in a temporary directory, are never trusted, never pinned and never committed): a request built, a token produced, the whole chain re-established from the preserved files alone, and the token refused for a wrong digest ("message imprint mismatch"), a wrong trust anchor ("certificate verify error"), a tampered token ("signature failure"), a different request's nonce ("nonce mismatch") and a swapped snapshot. `test/witness-reference.test.js` repeats that at every run of the suite, with a fresh throwaway authority each time.

## 1. The files, and where they live

```
assurance/witness/
  synthetic/manifest/<type>/<date>.jsonl     Stage 2B only: the synthetic line the first snapshot is over; not a record of the archive
  snapshots/<snapshot digest>.txt            the inventory snapshot, immutable (plan §4a, §4b)
  proofs/req-<request digest>.tsq            a request as built, byte for byte (RFC 3161 TimeStampReq, DER); one file per request, never rewritten
  proofs/<proof digest>.tsr                  an authority's response as received, byte for byte (TimeStampResp, DER); one file per response, never rewritten
  proofs/<proof digest>.json                 the sidecar: kind, authority, snapshot, formatVersion, request (the digest of the request it answers), obtainedAt (informational)
  proofs/failed/<date>-<request digest>/     a failed attempt, whole (headers, body, the reason); never a proof
  trust/<authority>/root-<yyyy-mm-dd>.pem    the authority's root as the authority publishes it, alone in its file (§5 step 4), dated when captured
  trust/<authority>/chain-<yyyy-mm-dd>.pem   the authority's intermediate chain as published, dated when captured; given to the tool as untrusted
  trust/<authority>/CAPTURE-<date>.txt       where each file came from and the digest of the bytes as served
  policy/<authority>.json                    the verifier's own pinned trust: the root's fingerprint and the policy identifiers approved by a reviewed decision (plan §4c)
  receipts/<snapshot digest>.json            the generated receipt set: the proofs of one snapshot, by digest; never hand-edited
```

A request is named by the SHA-256 of its own bytes (the reader's 2A-02): a second request for the same snapshot has a second nonce, a second digest and a second file, and a file that exists is never written again, so a submitted request keeps the exact bytes its response must be checked against. A response is named by the SHA-256 of its own bytes, and its sidecar names the request it answers; two authorities over one snapshot are two requests and two responses, each pair linked. The sidecar carries no time of ours that anything reads; the time is read from the token.

## 1b. The archive's snapshot, print-only (Stage 2C)

The snapshot of the archive is built by the owner, on a machine with read access to the archive, by `symposium/scripts/witness-inventory.js` under the harness's own configuration, after the read-only preflight (`witness-preflight.js`) has said *ready*. The command enumerates the current manifests to the last page of the listing, lists every version under the manifest root to the last page, pairs each manifest with its exact current version (a delete marker apart), requires the two listings to agree on each object's size and ETag, reads each named version and refuses one the service substitutes, hashes the exact bytes, hands the entries to the layer's pure builder (`witness/snapshot.js`), and prints the snapshot, its digest, each path with its version identity and digest, and the limits. It refuses, printing no snapshot, any enumeration that is not complete and consistent. It writes nothing, anywhere, and sends nothing: the printed snapshot is pasted back, reviewed for its scope, identities and digests, and only then preserved under `snapshots/<digest>.txt`, and only then, on the owner's separate word, requested and submitted as §2 and §3 say. A snapshot so built is a commitment to what the listing showed at the time; it is not an atomic view of the archive and proves nothing about completeness.

## 1c. The portable evidence package (Stage 3, first step)

`node shared/assurance/bin/witness-package.js build --snapshot <digest> --out <dir> [--tar <file.tar.gz>] [--commit <sha>]` assembles the preserved files of one witnessed snapshot (the snapshot, each proof with its request and sidecar, the receipt set, each authority's root, chain and capture note as published, and the authority's policy as evidence of the lab's decisions) into a folder mirroring this layout, with `PACKAGE.json` (the inventory with every digest; the repository commit it was built from, as provenance and never as trust), `VERIFY.md` (the recipient's procedure: the verifier obtained and chosen apart from the package; `sha256sum -c`; the reference tool; the decision under the recipient's own policy; the same decision by hand with OpenSSL alone; what it means and does not) and `checksums.sha256`; `--tar` writes the folder as a reproducible archive with a fixed time and sorted entries. Every source is checked against its own name before it enters; nothing existing is ever written over. `check <dir | file.tar.gz>` reads a package back and reports integrity and structure relative to the package's own manifest, refusing an unsafe path, a duplicate entry, an unlisted or missing file, a modified checksum file and an unknown format version, and says every time that it has not checked authenticity, trust or time. An archive is refused before anything in it is parsed when the file as given or the bytes it unpacks to exceed a ceiling far above any package (the reader's P3-01, 2026-10-15); zlib itself stops at the ceiling, so a small file that unpacks to a great deal never fills memory. `check` also requires the files the package's own claims need (the reader's P3-02): for each proof `PACKAGE.json` declares, the response, its sidecar and the request the sidecar names; the receipt set for the snapshot, listing exactly the declared proofs; for each authority, its policy and a root as published. A reduced but self-consistent package, its inventory and checksums regenerated around what was left, is refused as incomplete by name; that is completeness of structure read from the package's own words, and still not authenticity or time. A package never appoints its own trust (§6): a recipient verifies under the pinned policy of their own copy of the verifier, so a package carrying a stranger's root and a policy pinning it is refused as `root_not_pinned` however valid its token. The archive's first package is `assurance/witness/packages/<snapshot digest>.tar.gz`, rebuilt by the evidence test at every run from the preserved files and the policy as it stood when the package was built, and compared byte for byte; a later revision of the policy (a dated decision, §6) does not alter a committed package, and the test holds the copy a package carries to be an earlier revision of the live policy, every pin and identifier it names still pinned and approved.

## 2. Build the request (Stage 2A: built, inspected, never sent)

From a preserved `snapshot.txt`:

```
node shared/assurance/bin/witness-request.js --snapshot <snapshot.txt> --out assurance/witness/proofs
```

which runs, over the snapshot's recomputed digest `<hex>`:

```
openssl ts -query -digest <hex> -sha256 -cert -out req-<request digest>.tsq
openssl ts -query -in req-<request digest>.tsq -text
```

`-cert` asks the authority to include its certificate in the token; the nonce is included by default and is what binds a response to this request and no other. The command prints the snapshot digest, the request digest and the request's fields, and sends nothing.

## 3. Submit (Stage 2B only, by hand, on the owner's word; not part of 2A)

The one step that leaves the boundary, run by the owner after naming the authority, with the hygiene the reader asked for (2A-05): a bounded time, a required HTTP success, the response's type and status checked, the raw response preserved even when it fails, and nothing ever overwritten. A retry is a new request (a new nonce, a new file), never a rewrite.

```
curl --fail-with-body --max-time 30 -sS \
  -H 'Content-Type: application/timestamp-query' \
  --data-binary @req-<request digest>.tsq \
  -D response.headers -o response.bin -w '%{http_code}\n' \
  <authority URL>
```

`--fail-with-body`, not `--fail` (the reader's 2A-R02): on an HTTP error `--fail` exits non-zero and drops the body, while `--fail-with-body` exits non-zero and keeps it, so a failed attempt's response survives for examination; it is kept under `proofs/failed/`, never as a receipt. It needs curl 7.76 (2021) or later; `curl --version` first.

`bin/witness-submit.js` is this step as one command: it refuses before sending if the request is not named by its own digest or the snapshot given is not the request's; it captures the authority's published root and chain first, from addresses given on the command line, as served and with their digests (step 4 below); it runs exactly this curl exactly once; it applies checks 1 to 3 below and preserves the result either way; and it shows the reference tool's result under the captured root, which is the tool's result and not establishment (§6). For the first run, `assurance/witness/run-2b-digicert.sh` holds every address and file name in the open.

Then, in order, and stopping at the first that fails, with the failure written up and the raw files kept under `proofs/failed/<date>-<request digest>/`:

1. The HTTP status is 200 and `response.headers` says `Content-Type: application/timestamp-reply`. Anything else is not a token and is kept as a failed attempt, never as a proof.
2. `openssl ts -reply -in response.bin -text` reads it, and its status is `Granted.` (or `Granted with modifications`, which is then read in full before it is accepted). A rejected or failed status is a failed attempt.
3. The response is named by its digest: `sha256sum response.bin`, then `mv response.bin proofs/<proof digest>.tsr`, refusing if a file of that name exists; the sidecar is written with `request` set to the request's digest.
4. The authority's chain is captured from the authority's own published page (never from the token alone) into `trust/<authority>/chain-<date>.pem`, with the page's address and the capture date in the write-up.

## 4. Inspect the response

```
openssl ts -reply -in <proof>.tsr -text
openssl ts -reply -in <proof>.tsr -token_out -out token.der
openssl ts -reply -in token.der -token_in -text
```

The first shows the reply's status. The fields of the token, the policy identifier, the message imprint (which must equal the snapshot digest), the serial, the time stamp, the accuracy, the nonce and the authority's name, are read from the signed token alone, the last two lines, under `TST info`. A reply's status text lies outside the authority's signature and the tool prints it, line breaks and all, before the token, so a copy of a real reply can carry a status text that looks like those fields while the signature still verifies (an outside review of October 2026, its finding V1, 15 Oct; the preserved replies carry no status text). `reference.js` reads them this way from 2026-10-16, held by `shared/assurance/test/witness-reference-signed-fields.test.js`, and packages built from that day (format 2) say so in `VERIFY.md` step 4b. The package built on 2026-10-15 (format 1) is kept as it was built and still rebuilds byte for byte: its step 4b reads the whole reply, so whoever follows it by hand reads the token alone, as above. The policy identifier seen here is *observed*, not approved (§6).

## 5. Re-establish the whole chain from the preserved files (the reader's 2A-03)

A valid response to a valid request proves nothing about the snapshot in hand unless the request is shown to be over that snapshot. So verification is of the chain, not of the token alone, from preserved files only:

1. `snapshot.txt` parses strictly, and its digest is recomputed from its bytes.
2. The request reads back, and its message imprint equals that digest.
3. The token reads back, its status is granted, its message imprint equals that digest, and its nonce equals the request's.
4. The trust file holds exactly one certificate, the pinned root, and no other PEM block, and its fingerprint is read (the reader's 2A-R01). The tool trusts *every* certificate in the file it is given as `-CAfile`, so a file holding the approved root and then another would let a token verify through the other while a fingerprint of the file named the approved one; the wrapper refuses such a file before the tool runs (`trust_file_not_single`: a second certificate, a CRL or a key), and intermediates are given apart, as `-untrusted`, never in the trust file. The invariant is exactly that, one certificate and no other PEM block; text outside PEM blocks is not refused, since the tool loads nothing from it (the reader's final recheck).
5. The token verifies against the request (nonce) and the trust anchor (signature, path):

```
openssl ts -verify -queryfile req-<request digest>.tsq -in <proof>.tsr -CAfile <pinned root>.pem [-untrusted <intermediates>.pem]
```

`witness/reference.js`'s `verifyChain` runs all five and reports each; `verify` runs step 5 alone (with step 4's refusal), by request file or by digest, and when both a request file and a digest are given it requires the request's imprint to equal the digest and refuses otherwise, never choosing one in silence (the reader's 2A-03).

`Verification: OK` at step 5 establishes exactly this: the token binds this digest and this nonce, was signed by a certificate that chains to the root given, and carries the time shown. It does not establish that the snapshot was complete, when any record was made, who published anything, or that the authority's clock was right beyond the authority's own policy. `-untrusted` may take the preserved chain or the token's own certificates for building the path, never for trust.

## 6. Trust from the policy, never from the token (the reader's 2A-04)

The reference tool verifies against whatever root it is handed, as a generic tool should. The trust decision is made apart, before a verification counts as evidence:

1. The root given as `-CAfile` is fingerprinted (`openssl x509 -in <root>.pem -noout -fingerprint -sha256`; `reference.rootFingerprint`), and that fingerprint must be one of the anchors pinned in `policy/<authority>.json`, which were captured from the authority's own publication and reviewed, never from a token or a bundle.
2. The token's policy identifier (§4) must be one the policy approves. The first real token *reveals* the authority's identifier; it is then confirmed against the authority's published policy document and approved by a reviewed decision entry, and only then added to `acceptedPolicies`. A policy with no approved identifier establishes nothing, by design, so the first token of an authority is never "established" until that decision is made.
3. `receipts.checkPolicy({ policy, rootFingerprint, tokenPolicy, algorithms })` applies these rules and the two below, and names what fails.
4. **The one acceptance rule** (`witness/establish.js`; the reader's recheck, 2A-R01): a timestamp is *established* only when the whole chain of §5 holds, the trust file included and the algorithms read, *and* the policy of this section approves the root, the identifier and every algorithm met. Either failing alone is not established; a check that cannot be completed (the tool absent, a file missing, an error) is not established and says so. The result names every part that stands in the way. Nothing else in the layer may call a timestamp established; Stage 2B's write-up and Stage 3's "independent timestamp" reading rest on this decision.
5. **The algorithms, named and judged** (Stage 3 step 2, 2026-10-15, repaired after the reader's review the same day, P3-S2-01 and P3-S2-02; `HOW_WE_BUILD` §2 rule 12). `reference.verifyChain` reads from the evidence and from the tool, never by inference: the imprint's digest algorithm (the request's and the token's must agree); **the token's own signing digest and signature**, from the one SignerInfo of its CMS structure as the tool prints it (`openssl cms -cmsout -print`), apart from the imprint and apart from any certificate's signature, a bare RSA identifier judged together with the digest it signed (`rsaEncryption` with `sha256` is `sha256WithRSAEncryption`); and, **along the path the tool verified**, each certificate's signature algorithm and public key with its size. The signer is the certificate the tool itself used to verify the token's signature (`openssl cms -verify -noverify -signer`; a token whose signature does not verify names no signer), and the path is the chain the tool's verifier prints from that signer to the anchor under the time-stamping purpose (`openssl verify -show_chain -purpose timestampsign`) with the token's certificates and the untrusted file as the only candidates; each depth is bound to one certificate by its subject, and a subject two different certificates share at a depth is refused as ambiguous, never guessed. The anchor's key is in, since the path's last signature is made with it; the anchor's own signature is out; a cross-signed copy of the root a token may carry is read, reported and left out. A chain whose algorithms cannot be read, whose signature does not verify, or whose path the tool did not verify does not hold. `receipts.checkPolicy` then requires every name met to be one the policy accepts for that role (`acceptedAlgorithms`: `digest`, for the imprint and the signer's digest alike; `signature`, for the token's own signature and each certificate's; `publicKey`) and one the verifier's algorithm-status table (`receipts.ALGORITHMS`: name as the tool prints it, role, standing, date, basis) holds as accepted, and names where each was met. An unknown name is refused by name; a name the table refuses is refused whatever a policy lists; a deprecated name never yields an unqualified pass; a key below the table's minimum is refused as too short. A change of any name's standing is a dated decision in the table and in the policy, never a token's appearance.
6. **The policy's own version and decisions.** A policy carries `formatVersion` (1 today) and is refused without one or with one the reader does not know, so a later policy is never read as an earlier one; `acceptedAlgorithms` by role, each a name the table knows and does not refuse, no role left empty; and `decisions`, dated entries (`date`, `decision`, `subject`, `basis`) recording the anchor pinned, the identifier approved, each use approved and the algorithms accepted. The prose in `notes` is kept as written and is not the record of a decision; the entries are.

**The format facts** (the agility assessment of 2026-10-14, §6): the snapshot format is version 1 by its line grammar, and any future format begins with a line the version 1 parser refuses, so a later file can never be read as an earlier one; `kind` and `formatVersion` on a proof's sidecar are the extension points, and a new kind never touches an old proof; the policy's `formatVersion` and `acceptedAlgorithms` are its own, above. Nothing in this step changed a preserved snapshot, request, response, receipt or root, or any historical decision.

No root is ever added to a policy to make a failing verification pass; a verification that fails under the pinned policy is a failed attempt, written up as such. A portable evidence package (Stage 3) carries the policy and the root as evidence of the lab's decisions and as material for building the path, never as the recipient's trust: the recipient verifies against the pinned policy of their own copy of the verifier, authenticated apart from the package, and a package whose root or policy differs from it is refused (the reader's correction of 2026-10-15; `HOW_WE_BUILD` §2 rule 12).

## 7. The refusals the procedure must show (the falsification matrix, plan §7)

| Case | How | Expected |
|---|---|---|
| a wrong digest (Test 2, a proof on the wrong evidence) | `verify` with another digest | `Verification: FAILED`, "message imprint mismatch" |
| a swapped snapshot (2A-03) | `verifyChain` with another snapshot file | fails at "the request's imprint is the snapshot's digest" |
| a request file and a digest that disagree (2A-03) | `verify` with both | refused before the tool runs: "the request's imprint … is not the digest given" |
| a wrong trust anchor (Test 8) | `-CAfile` another root | `Verification: FAILED`, "certificate verify error" |
| a trust file holding two roots, the approved one first (2A-R01) | `verify`, `verifyChain` or `establish` with the combined file | refused before the tool runs: "trust_file_not_single"; the tool alone would have said OK through the second root |
| a root not in the policy (2A-04) | `checkPolicy` | "root_not_pinned" |
| a policy identifier not yet approved (2A-04) | `checkPolicy` with an empty approved list | "policy_identifier_not_yet_approved" |
| a chain that verifies under a root the policy does not pin, or a policy that passes over a chain that fails (2A-R01) | `establish` | "not_established", the failing half named; never established on one half |
| a tampered token (Test 8) | one byte of the `.tsr` changed | `Verification: FAILED`, "signature failure" |
| a different request's nonce (replay) | `-queryfile` another request | `Verification: FAILED`, "nonce mismatch" |
| a fake time in our own JSON (Test 1) | the sidecar edited | nothing changes: no field of ours is read as a time |
| an algorithm the table refuses (Stage 3 step 2) | a SHA-1 request and its token, valid to the tool, through `checkPolicy` or `establish` | "algorithm_refused: digest sha1, met as the message imprint"; never established, whatever the tool said |
| a token signed with a refused algorithm over an accepted imprint (the reader's P3-S2-01) | a SHA-256 request, an accepted signer certificate, and the token itself signed with SHA-1, valid to the tool | "algorithm_refused: digest sha1, met as the token's signing digest" and "algorithm_refused: signature ecdsa-with-SHA1, met as the token's signature"; never established |
| a token whose signature does not verify, or a path the tool did not verify (P3-S2-02) | a tampered token; an anchor the chain does not reach | the algorithms step fails ("no signer is named"; "did not verify a path"); `checkPolicy` says "algorithms_not_given"; never established |
| a path the tool printed that two different certificates could fill at a depth | `verifiedPath` with such candidates | refused as ambiguous; never guessed |
| an algorithm the table does not know | `checkPolicy` with a name not in the table | "algorithm_unknown", refused by name |
| an algorithm the policy does not accept | `checkPolicy` under a policy listing other names for that role | "algorithm_not_accepted" |
| a deprecated standing | `checkPolicy` with a table marking the name deprecated | "algorithm_deprecated"; never an unqualified pass |
| a key below the table's minimum | `checkPolicy` with a 1024-bit RSA key | "key_too_short" |
| a chain whose algorithms cannot be read | `verifyChain` with no readable signer, or a path that does not reach the anchor | the algorithms step fails; `checkPolicy` says "algorithms_not_given" |
| a policy without a format version, or with one the reader does not know | `validatePolicy` | "policy_format_version_missing" / "policy_format_version_unknown" |
| a policy listing an algorithm the table refuses or does not know | `validatePolicy` | "policy_algorithm_refused" / "policy_algorithm_unknown" |

## 8. What is recorded of each proof, and what is never recorded

Recorded: the request and response bytes, each under its own digest and never rewritten; the sidecar with the request's digest; the chain as published with its capture date and source; the policy and the decision that approved its identifiers; the generated receipt set; the write-up of the run, including every failed attempt. Never recorded: any credential, any environment variable, the content of any manifest (the authority sees 32 bytes and nothing else), any time of ours presented as the authority's.

## 9. The native reading, measured against this procedure (Stage 3, step 3)

The same decision as §5 and §6, made without the reference tool by the native reading module (`shared/assurance/witness/native/`; the specification `assurance/PLAN-2026-10-15-witness-stage-3-step-3.md`): the structures read with the standard library's ASN.1 reader and by the pinned timestamp module, which must agree; the signature verified over the bytes as they stand; the path by the standard library's validator at the explicit verification time with the pinned anchor alone in the roots; the lab's checks over the signer and the token; the policy by `checkPolicy` as it stands. Run offline from the committed module bytes:

    node -e "const {loadNativeModule}=require('./shared/assurance/witness/native/load-node');const {nativeRead}=require('./shared/assurance/witness/native/reading');const fs=require('fs');loadNativeModule().then(({read})=>{const r=nativeRead({read,snapshot:fs.readFileSync('<snapshot.txt>'),request:fs.readFileSync('<req-*.tsq>'),response:fs.readFileSync('<proof>.tsr'),trustPem:fs.readFileSync('<root.pem>','utf8'),untrustedPem:fs.readFileSync('<chain.pem>','utf8'),policy:JSON.parse(fs.readFileSync('<policy.json>','utf8')),at:'<ISO date-time>'});console.log(r.outcome,r.reasons);process.exit(0);})"

It is an implementation under test until the reader accepts the run record: **the native reading and the reference decision must agree on every case of the equivalence harness**, `node shared/assurance/bin/witness-equivalence.js --out assurance/WITNESS-EQUIVALENCE-2026-10-15.md`, which the suite regenerates and compares at every run (the three columns: the tool, this procedure's decision, the native decision; the gate B against C; the rows where the native reading is stricter named, never counted as agreement). **The module's bytes must be the pinned build's**: `scripts/build-native.sh --check` rebuilds in a clean directory with the forced toolchain and compares; the suite runs it where the toolchain can be had. No page, bundle or sentence rests on the native reading; the reference tool remains this procedure's reading, and the native reading never replaces it, only agrees with it.

## 10. The witness on the page: a visitor's own device making the decision (Stage 3, step 4)

The decision of §9, made on a visitor's own device from the preserved files and the verifier's own trust material (the specification `assurance/PLAN-2026-10-15-witness-stage-3-step-4.md`, draft 3; the handoff `assurance/HANDOFF-2026-10-15-witness-stage-3-step-4.md`). Three readings are kept apart in words on every page that shows them: **evidence available** (the record's evidence bundle, as before); **witness verified** (the device read the timestamp response under the pinned policy and the authority's root, both served from this repository's files, never from the package); **record covered** (the record's digest › its index line › the archive's index file for that type and day, as witnessed, at the version the inventory names › the inventory the timestamp's imprint binds; `shared/assurance/witness/coverage.js`, bytes in and a result out). "Verified on this device" is said only when the second and the third both hold; a noncoverage is told apart from a missing file, an integrity refusal and unsupported checking, each by name; from no noncoverage is anything inferred about when a record was made.

What the Explorer serves for it, read-only and bounded (`explorer/src/routes/witness.js`): the preserved witnesses as a listing and as files by their exact names; the verifier's own policy and root with their digests; the checker (`native/verify.wasm` and `wasm_exec.js`) at paths carrying their hashes, immutable, refused unless the bytes are `HASHES.json`'s; and one day's index file at the stored version a committed inventory names, `GET /api/witness/manifest?path=&version=`, which exists only for a (path, version) pair a preserved inventory lists, serves only bytes that hash to the listed digest, and, before releasing them, reads the current version of the same file and establishes that every line of the witnessed version is a line the Explorer lists today, byte for byte, of a registered type and a key it would serve (the disclosure gate, the reader's acceptance condition): anything else is 404, 409, 403 or 503 by name, never the current file in the version's place, never altered bytes. Whether the harness's role can read object versions is not known from here; a preflight reports it on the Health page, and when it cannot, every coverage sentence is "could not be checked here".

On the device: the verifier's browser copy (`shared/assurance/browser/`) carries `native/reading.js`, `coverage.js`, `snapshot.js` and `receipts.js` unchanged; `native/load-browser.js` loads the checker by its hashes, the runtime through a script element with its integrity attribute and the module hashed with the browser's own SHA-256 before anything is instantiated; the evidence sheet's Witness card (`witness-card.js`, in the Explorer's client code for its home page) and the Verify page's witness section (`explorer/src/client/verify/witness.js`) run the stages in order on the visitor's press and say one of the fixed sentences, which a test holds together with the words never said. The content policy allows WebAssembly on the two pages that press it and nowhere else.

Held by test: the browser copy wraps the sources unchanged and its decision over the preserved proofs equals Node's in every field, in a bare context always and in a real Chromium where one is installed (`test/witness-browser-copy.test.js`); the card and the section are driven without a browser through the copy and the committed module over the coverage fixture (`test/fixtures/witness-coverage/`, a throwaway authority's timestamp over a synthetic inventory listing a synthetic day's index file that holds the real proving-ground line, the synthetic positive case), and in Chromium on the real routes under the enforced policy, where nothing of the witness is fetched before the press, the result equals Node's step for step, and over the preserved DigiCert witness the honest sentence is "could not be checked here" (`explorer/test/home-witness-card.test.js`, `witness-card-browser.test.js`, `verify-witness.test.js`, `verify-witness-browser.test.js`, `witness-routes.test.js`). Where a test skips for a tool the machine lacks (Chromium, the pinned Go toolchain, openssl), the gate prints it with its reason. The equivalence harness's parser-strictness class (§9) is scoped to a demonstrated case: counted only where the mutated byte lies in a carried certificate the preserved reading left out of the path, a disagreement anywhere else.

Not established by any of this: that a visitor's check is independent of the origin that served the page (it trusts that origin for the checker, the policy and the root; what the device adds is that the computation is the visitor's own, over files they can keep and take elsewhere); the real archive record covered through the archive's own witnessed file, which no session can read; Safari, Firefox or a real phone, which the release gate tries; any promotion, which is the owner's word with nothing running.

## 11. The trust material's dates, and what happens when they pass (written down 2026-10-15)

One place for what was otherwise spread across the run records (`assurance/WITNESS-RUN-2026-10-14-digicert-synthetic.md`, `assurance/WITNESS-INVENTORY-2026-10-14.md`) and the cryptographic-agility assessment (`assurance/ASSESSMENT-2026-10-14-cryptographic-agility.md`), asked for by the owner so it is kept and, later, said publicly.

**The dates**, read from the certificates themselves:

| Certificate | Valid until |
|---|---|
| DigiCert's timestamp signer, "DigiCert SHA256 RSA4096 Timestamp Responder 2026 1", carried in both preserved tokens | 2037-11-04 |
| The intermediate, "DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1" | 2038-01-14 |
| The pinned root, "DigiCert Trusted Root G4" (`trust/digicert/root-2026-10-14.pem`) | 2038-01-15 |

**What happens when they pass.** Both readings (§5's reference and §9's native reading) validate the certificate path at an explicit verification time, and the page passes the device's clock as that time. After 2037-11-04, the preserved tokens of 2026-10-14 stop establishing: the path step refuses, the page says "Not established on this device", and the native reading's test at 2040 already shows it. That is the standard behaviour; the standard remedy is renewal, below, not validating at the token's own time.

**What can change, and what changes it.** The pin changes only by a dated decision in `policy/digicert.json`, reviewed by the outside reader; nothing outside the repository can change it, and nothing changes it automatically, by design (trust never from the evidence). DigiCert issues new signer certificates about yearly; they chain to the same root, and the readings accept them with no change here. A successor root would be refused for new tokens until it is pinned by such a decision; tokens under Root G4 keep their root. A certificate DigiCert withdraws would not be noticed: neither reading consults revocation, and each says so ("revocation not checked"); it would be learned from DigiCert's announcement.

**What is in place, what is planned, what is missing.**

- In place: the request, the response and the trust material preserved as files with their sources; every trust decision dated in the policy; the reference procedure, independent of the lab's code.
- Planned, not built: renewal, a new proof over the earlier evidence and its earlier proofs taken before they age out (the assessment, §2 and §5; its trigger, an authority's or an algorithm's deprecation date, and now also these dates); a second authority (Sectigo), the redundancy against one authority's trouble; a second, independently controlled copy of the witnessed index-file versions (the assessment, §3).
- Missing: a watch on the dates. Nothing warns as 2037-11-04 approaches. A small monitoring-only item, the owner's to authorize: a test that fails some years before the first expiry, and a Health page row giving the date. It would change nothing; changes stay decisions.

**Built the same day, on the owner's word: the watch.** `witness/trust-dates.js` finds the certificates on the path of every preserved witness (the timestamp signer carried in each response, the intermediate and the pinned root in the trust directory) and reads their dates with Node's own certificate reader; it decides nothing about acceptance. `test/witness-trust-dates.test.js` fails from three years before the earliest end, today from 2034-11-04, and the Health page's Trust dates row shows the earliest end and that date. The rule it enforces is in `HOW_WE_BUILD.md` §4.
