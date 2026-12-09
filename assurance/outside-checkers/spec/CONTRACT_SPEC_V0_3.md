# The AEIIEA record contract 0.3.0, draft 0.3 (2026-11-18)

**Status:** draft 0.3, begun 18 Nov 2026, not published; contract **0.3.0, provisional** until the sitting that takes checker 0.7.0 live. Both outside checkers, written from this text and the vectors alone, agree with ours on every case (22 Nov; §1.4). It sits beside draft 0.2 (`CONTRACT_SPEC_V0_1.md`, commit `26dd4e4b` on `claude/spec-v0-1`), which is kept as written. Every rule is cited at the builder's commit `5d98fad8`, the code live since 21 Nov (see Conventions).
**License:** this text CC BY 4.0; the conformance vectors CC0 1.0; the checker's code Apache 2.0 (§10).

---

## What a record is, and how one is checked

*This page is for anyone, not only engineers. The rest of the document says the same things exactly.*

**A record is one file, kept exactly as it was written.** AEIIEA has four sorts so far:
- a debate, made by the lab's debate harness;
- a capture's receipt, which says how a web page or file was fetched and names what came back;
- a reading, which says what was read from a capture;
- a model snapshot's receipt, which names a published model's files at one revision.

Only debates are kept in the archive today. The other three can already be checked, and are not kept yet.

**A fingerprint** is a 64-character code worked out from a file's exact bytes, written `sha256:` and then the code. Change one byte of the file and the fingerprint changes. A fingerprint names those bytes and no others, wherever they are kept and whatever the file is called.

**What a record says about itself.** Inside its own bytes, every record states seven facts about itself:
- what kind of record it is;
- which version of its kind's shape it follows;
- which run made it;
- which system made it;
- its origin class: *organic* (the world's bytes, and our receipt of them) or *synthetic* (anything our systems made);
- what it is for;
- how it was produced.

Newer records also state which version of this contract they were made under. A record may carry **links**: each says the record was made from (`derivedFrom`) or belongs to (`partOf`) another file, and names that file by its fingerprint and nothing else.

**How the archive keeps a record.** When the archive admits a record, it does two things:
- it stores the record's bytes under a name made from the record itself. A new debate's name holds the start of its own fingerprint and the time the record says it was made;
- it adds one line to that day's **index**. The line holds the record's name, the record's fingerprint (the **seal**), the seven facts, and the time the archive admitted it.

By rule, index lines are only ever added, never changed. **A record is its sealed bytes.** The same record saved again gets the same name, the same bytes and its one index line, whatever day it is saved again. A record that differs by one byte is another record.

**How anyone checks a record.** A record travels in a **bundle**: one folder holding
- the record;
- its index line;
- its kind's two shape files (schemas);
- a summary, `bundle.json`;
- a list of every file's fingerprint;
- when the record has links, the files they name, where the bundle can carry them.

A **checker** opens the folder with the network unplugged and runs nine checks on every record:
1. every file in the folder is the one the list names;
2. exactly one record is there, of the size the summary says;
3. the record's bytes have the fingerprint its index line seals, and the line is filed under its own day;
4. the record and its line agree on the seven facts;
5. the line names the record by the name the archive's rules give it;
6. the summary says only what the carried files say;
7. the record and its line have the shape their kind's schemas give, for the record's own version;
8. each link is well formed, and where the bundle carries the file a link names, that file has that fingerprint;
9. the summary claims no assurance the folder cannot back.

Then come the checks the record's own kind adds. Debates have four. The other kinds have none, by design: the nine are all they are held to.

**What the checker says.** It gives one of four verdicts:
- **pass:** everything checked held;
- **partial:** something could not be checked here, and the result says what;
- **unresolved:** the checker could not tell which rules apply to part of the record;
- **fail:** something did not hold.

Beside the verdict it gives every check's result with a fixed code, what the bundle establishes and what it does not, and the record's history: the rules the summary says the record was made under, the rules the checker ran, and the plain statement that when the record was made is not established.

**What a pass tells you, and what it doesn't.**
- **The bytes.** The record is exactly the file its index line seals, byte for byte. This is the strongest thing a pass says.
- **Who made it, and when.** The record states these in its own fields. The checker confirms that those recorded fields are present and agree with each other. It does not establish who really made the record or when it really existed. A time fixed from outside comes from a timestamp, signed by an outside authority, over the whole list of the archive's index files (§7), never from the record.
- **Links.** A link is confirmed only where the bundle carries the file it names; otherwise that link is "not checked" and the verdict is partial. A confirmed link says the file carried has that fingerprint. It does not say the file is itself a sound record, nor that the record really was made from it.
- **Meaning.** Whether a debate argued well, or a reading quotes its source rightly, is never the contract's to check.

**Two times.** A record states when it was made. Its index line states when the archive admitted it. They are different times, and nothing assumes they agree.

**The rule of thumb** (Atlas/Agora's, adopted 14 Nov): *the contract says how records point at things and how a checker confirms the pointer, never what a domain object looks like.* Everything one kind needs (a debate's instrument, a receipt's list of originals, where in a source a value was read) lives in that kind's own schema and checks.

---

## About this draft

**Why it exists.** Draft 0.2 (22 Oct) described the code as it stood before the core sitting. Since then the sitting has changed what the checker accepts and refuses, stop by stop: stops 1 to 5a are live (2, 10, 13, 16 and 21 Nov; checker 0.6.0 since 21 Nov), and stop 5b, this draft's own, comes next. This draft writes those decisions in, each dated where it was made, so that a stranger can write a checker from it alone. It was started on the owner's word of 18 Nov, alongside stop 5a (the design branch's `45-checklist.md`, Stop 5).

**What it covers that draft 0.2 did not:**
- the registry of record kinds, with its four rows, three of them not live and checked by the core alone (§2.3, §6.5; stop 2, 10 Nov; stop 4, 14 Nov);
- a record read by the schemas its own version names, and the derivations of older profiles kept frozen (§6.4 checks 6 and 7, §6.5; stop 3, 11 to 13 Nov);
- a record's history beside every verdict (§6.7; stop 3);
- a record's links, bundle format 0.3 and `linked/`, a target not carried, and the full rule of check 8, with the points an outside reader asked for (§2.5, §6.2 to §6.4; stop 4, 14 and 15 Nov; the outside read of stop 4, F2);
- the contract's own version, `contractVersion`, and 0.3.0 (§1.4; 15 Nov);
- the small rule fixes of stop 1: strict JSON, real dates, the checksum list read strictly, a misfiled index line, a key part that is not text, values of the wrong shape (§2.1, §6.2, §6.4; 28 and 29 Oct);
- a core-only checker (§1.3, §6.5; 9 Nov);
- from stop 5a, live since 21 Nov:
  - the debate at schema 1.4.0, with any contract version the rule of §1.4 allows;
  - a record's name made from its seal and its own sealed time;
  - the two times, identity, and `canonical` as it holds;
  - the writer's four promises and where its guard ends;
  - one line per record whatever day it is saved again;
  - day files read as the writer writes them, and the owner's remedy for a damaged one.

  See §2.2, §2.6, §2.7, §4.2 and §5; each is dated, from 17 to 21 Nov.

**The owner's answers of 18 Nov** on the questions this draft first left open are written in, each marked where it applies (the design branch's `30-answers-to-stage-notes.md`, "Stop 5b: the spec's draft 0.3, read" and "Stop 5a's unit 5 read", `3aaf22a6`; the review session agreed with each):
- `bundle.json` stays part of the contract (Q2);
- the one fact check 6 took from `bundle.json` on trust is removed at this version (G27);
- no third origin class (Q3);
- the first group of missing vectors is made before the outside checkers (Q4);
- the three licences (G20).

Two of these, G27's removal and G32's refusal, change the checker. The builder builds both in stop 5b, and until then the reference at `b72fc655` still behaves as before, which each place says.

**What it still leaves open** is at the end: the known gaps, each with its status and a recommendation. Only the owner, with the design session, decides those.

**Stop 5a is live** (21 Nov; deploy from `5d98fad8`; checker 0.6.0). Its outside read and re-reads are filed on the design branch (`52-stop-5a-outside-read-prompt.md`, `52-reports/`), and its decisions are folded in here, each dated (§2.2, §2.6, §2.7, §5.4).

**The outside checks are in** (22 Nov). ChatGPT (Python) and Kimi (Go) each agree with ours on all 211 cases. The review session's three clean-room checkers (Rust, Go and Python) held to the words where the words and the vectors part, and found where they do. One round of words is written in, each dated 22 Nov: §2.5, §4.2, §5.1, §6.2, §6.3, check 6 step 7, §6.7, §7.5, §7.6, §8.1, §8.3, §8.5, Annex A.3 and A.6, and G35 and G36. Where the lab's checker does otherwise, the builder makes it match, with a vector (§8.5).

**Stop 5b is built** (22 Nov; checker 0.7.0, not live): G27's removal and G32's refusal, §8.5's first group of vectors (s52 to s85) and two kept from a fuzz test (s86, s87), the licence files, and the package for the two outside checkers, which carries this text. After the outside checks, the builder made the vectors and the changes they called for, s88 to s105 (§8.5). Each changed rule here says what the live 0.6.0 still does until 0.7.0 goes live.

**Both outside checkers are back on the final package** (22 Nov). On the package built from this text at `5a4d32cf` (SHA-256 `49e2e9d1…`), ChatGPT's and Kimi's checkers, each brought to the clarified text, agree with ours on all 231 cases, and so do the review session's three clean-room checkers. Stop 5b's outside read is closed with no hold. The words held back until both reports are written in as a second round, each dated 22 Nov, with no vector and no rule changed: what the lab's code does today, read from the code (§4.2, §5.1, §6.2, check 6 step 7, §6.7, §7.5, §7.6, §8.1 to §8.3, §8.5, and G23, G28, G32, G34 and G35).

**The builder's implementation status, per gap, is in** (21 Nov): what the code live since 21 Nov does for each known gap, G1 to G34, in the table at the end of the known gaps, as the builder sent it, beside the spec's own reading and never changing it. It brought one correction, G21's: the whole commit map is already published with each deploy.

**How to read it.** The first page says what a record is in plain words. §1 says what conforms and how versions work. §2 to §5 cover what a writer makes and the archive keeps: the record, its seal, its name, its index line. §6 covers the bundle and every check, and §7 the timestamp over the index. §8 lists the vectors and the procedure a stranger runs. §9 says what none of this establishes, and §10 gives the license. Annex A is the debate's own profile. The known gaps and the open questions close the document.

---

## Conventions

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174, and only when written in capitals.

**Citations.** Most rules end with the place in the code they were read from, in square brackets, as `file:line` or `file:first-last`. The short names stand for these paths at the builder's commit `5d98fad8` (branch `claude/code-review-session-jJ3GZ`), the commit promoted live on 21 Nov at stop 5a. The checker's own files there are byte for byte those of `b72fc655`, which this draft first cited; only the writer, the exporter's lookup, the release list and `ARTIFACT_CONTRACT.md` changed between the two:

| Short name | Path |
|---|---|
| `verify.js`, `kernel.js`, `kinds.js`, `bundle.js`, `export.js`, `resolve.js`, `releases.json` | `shared/assurance/<name>` |
| `hash.js`, `json.js`, `datetime.js`, `result.js`, `compare.js`, `json-schema-subset.js` | `shared/assurance/lib/<name>` |
| `store.js` | `shared/assurance/schemas/store.js` |
| `registry.js` | `shared/assurance/profiles/registry.js` |
| `profile.js` | `shared/assurance/profiles/symposium-session-assurance.js` |
| `frozen-0.1.0.js`, `frozen-0.2.0.js` | `shared/assurance/profiles/frozen/symposium-session-assurance-<version>.js` |
| `aeiiea-verify.js` | `shared/assurance/bin/aeiiea-verify.js` |
| `snapshot.js`, `coverage.js`, `establish.js`, `receipts.js`, `PROCEDURE.md` | `shared/assurance/witness/<name>` |
| `layout.js` | `shared/storage/layout.js` |
| `admit.js`, `held.js`, `s3.js`, `local.js`, `adapter.js`, `origin.js`, `session-lock.js` | `symposium/src/server/storage/<name>` |
| `ARTIFACT_CONTRACT.md` | `symposium/docs/corpus/ARTIFACT_CONTRACT.md` |
| `NOTE.md` | `explorer/docs/build-2026-10/core-sitting/NOTE.md` |
| `contract-sentences.test.js` | `symposium/src/test/contract-sentences.test.js`: one test for each of `ARTIFACT_CONTRACT.md`'s sentences amended on 18 Nov |
| `stop-3.md`, `stop-4.md` | `assurance/releases/<name>` |
| `policy.json` | `assurance/witness/policy/digicert.json` |
| `<8 hex>.schema` | the published schema `shared/assurance/schemas/published/<its full SHA-256>.json` (§6.5 lists them) |

The witness's files (`snapshot.js`, `coverage.js`, `establish.js`, `receipts.js`, `PROCEDURE.md`) are unchanged since draft 0.2's commit `cc62aa7e`, so their line numbers are draft 0.2's too.

**Dated decisions.** A rule decided after draft 0.2 says where and when, in parentheses: "(stop 4; the design session, 14 Nov)". The design session's answers are in `explorer/docs/redesign-2026-10/30-answers-to-stage-notes.md` on the design branch (`claude/aei-iea-framework-eval-m1phxa`), under the date given; the builder's record of each stop is `NOTE.md`.

**The reference checker** means `shared/assurance/` at `5d98fad8`:
- the checker `aeiiea-verify` 0.6.0 [verify.js:39], live since 21 Nov at 13:59:34Z (stop 5a; 0.5.0 before it, from 16 Nov), as `releases.json` records;
- bundle formats 0.1, 0.2 and 0.3 [kernel.js:25];
- contract versions 0.2.0 and 0.3.0 [verify.js:59];
- the debate's profile `symposium-session-assurance` 0.2.0 [profile.js:33-35], with 0.1.0 and 0.2.0 held frozen [profile.js:492-495].

**Notation.** In §6 and Annex A:
- `R` is the record as read, `L` the index line as read, `B` `bundle.json` as read;
- `S` is the carried instrument snapshot as read (or null), and `C` the carried custody file as read (or null);
- `K` is the record's kind, its row in the registry (§2.3), or null;
- `P` is the profile selected for the record (or null);
- `res` is the resolution of a debate record's instrument (Annex A.3; null when `P` resolves none).

"Absent" means the member does not exist; JSON `null` is a value. "Own member" means a member the object itself has: never one that a language's objects inherit, such as `constructor` or `__proto__` in ECMAScript (G31; stop 1, 29 Oct). Every lookup in this text, of a kind, a profile, a schema version, a member or a key, is of own members only.

---

## 1. Scope, conformance and the version rule

### 1.1 Scope

This document says:
- what an AEIIEA record is, as stored bytes, and what a writer checks before storing one;
- how a record is sealed, named and filed, and how its index line commits to it;
- how a record travels with its evidence as a bundle, and how a checker checks a bundle with no network;
- how the archive's index files are timestamped, and how anyone checks that.

It is meant for every kind of record. Where a rule belongs to one kind, it is that kind's row in the registry (§2.3), its schemas, or its profile (Annex A), and is said so.

Out of scope:
- what a record's body says, beyond what its kind's schema and profile check (§2.4);
- who may write to the archive;
- the Explorer;
- signatures, of which this version has none (§9.2);
- what others say about a record (§9.3).

### 1.2 Roles

| Role | Does |
|---|---|
| **Producer** | makes a record (the debate harness; later Atlas/Agora's tools) |
| **Writer** | admits a record, stores its bytes and appends its index line (§2 to §5); the producer's storage layer |
| **Archive** | keeps the records and the day files of index lines; keeps every stored version |
| **Generator** | assembles one record's bundle from explicit inputs (§6) |
| **Checker** | checks a bundle folder offline and gives a verdict (§6, Annex A). Draft 0.2 called it the verifier; the code still does |
| **Witness checker** | checks a timestamp over an inventory of index files, and whether a record's line is reached by it (§7) |

### 1.3 Conformance

The test of a protocol is that a stranger writes a checker from this text alone, and it agrees with the vectors (the review session's assessment of 22 Oct, §3). Reason sentences are free text and are never compared. The reference words a result from its code, never the other way round [result.js:2-8].

**A full checker conforms to this draft** when:
- it reads only the bundle folder and its own material, and makes no network request. Its own material is: its copies of the published schemas (§6.5), the registry of kinds (§2.3), the frozen derivations (Annex A.7), and the commit-to-snapshot map it is given (Annex A.3);
- it implements the core checks (§6.4) and every registered profile (Annex A);
- for every bundle vector of both folders (§8), given the map that the folder's `vectors.json` names, it reports the same verdict and, for every check in order, the same check id, status and code. A superseded vector is compared as §8.2 says.

**A core-only checker conforms** (Q1 of draft 0.2, decided by the design session on 9 Nov; stop 2) when it implements the nine core checks and the registry, and no profile, and keeps the three rules of §6.5:
- on every check it runs, its status is the full checker's, except that where a check's result would rest on a profile's work it says `not_checked` with the code `core_only`;
- it never passes a record whose kind names a profile;
- for a kind checked by the core alone by design (`profile: none`), it is a full checker.

No vector states a core-only result yet (§8.5).

**A witness checker conforms** when it reaches the expected outcome of every witness vector, checked as at the vector's own time (§7.5), and of every coverage vector (§7.6). OpenSSL's messages are never compared: their wording differs between OpenSSL versions.

**A writer conforms** when it stores only records that pass its admission (§5.4), and every line it appends meets §5. Then every record it stores, with its line, passes what a writer can foresee of a check: the seal (check 3), the identity fields (check 4), the key and the name (check 5), the shape (check 7), and the record-alone rules of the kind's profile.

**Conformance is agreement with the vectors, so the vectors must reach the edges where two languages differ.** A rule that no vector exercises cannot be told apart from a wrong reading of it. The core sitting's vectors were made from the rule, not from the reference's output, and the reference was then held to them (G22). §8.5 lists the rules that still have no vector.

### 1.4 The version rule

The owner's decisions of 22 Oct 2026, provisional until a review before anything is made public, with what has happened since:

1. **The contract's own version** is `MAJOR.MINOR.PATCH`. Draft 0.2 is contract **0.2.0**; this draft writes **0.3.0** (the design session, 9 and 15 Nov) [verify.js:45-59]. Version 1.0.0 is reached when an outside reader has built a working checker from the text alone, **and every rule a second language could get wrong has a vector** (draft 0.2's rule 1, the second condition on the owner's word of 22 Oct).
2. **0.3.0 is provisional** until two outside checkers, written from this text and the vectors alone, never from the lab's code, agree with the reference: two model families, two languages, neither JavaScript (the owner, 16 Nov; `45-checklist.md`, Stop 5). Every disagreement is settled by fixing whichever is wrong, theirs, ours, or an unclear sentence here, never by editing a vector. **Both have agreed** (22 Nov): ChatGPT's checker in Python and Kimi's in Go each give the reference's result on all 211 cases, each run again by the design session from its source. 0.3.0 stops being provisional at the sitting that takes checker 0.7.0 live, once both have run again on the package built after this round's words and vectors (the design session, 21 and 22 Nov).
3. **A published version is never edited.** A fix makes a new version. Until publication, vectors live in two folders: `conformance-v0.1/`, kept byte for byte as draft 0.2 left it, and `conformance-sitting/`, the core sitting's. Each draft adds vectors and changes none; a changed result is a new vector that supersedes the old one (§8.2).
4. **Every record names the version it was made under,** in its own `contractVersion` (G4). Each new kind's envelope requires it from the kind's first record, and the debate's from schema 1.4.0 (stop 4, 14 Nov; stop 5a, live 21 Nov) [80aa1dee.schema; 96e6ac72.schema; 18e3b827.schema; adc721c0.schema]. The 5,016 debate records sealed at 1.3.0 name none: their contract is *undeclared*, and they read exactly as before [verify.js:75-84]. No 1.4.0 debate is in the archive yet. The first comes after stop 5b's two outside checkers (the owner, 21 Nov; the builder's status, G4).
5. **A new version may add rules or check more, never less.**
6. **A change that would make an old record check differently** takes a new major number and a dated note. Old records are never relabelled. Each go-live re-checks every record in the archive and must give the same results (`49-the-core-on-one-page.md` §3, on the design branch).
7. **An older record is checked by today's checks** (F-28, settled at stop 3, 11 to 13 Nov). The verdict comes from today's checks alone. The record is read in the shape its own version names (§6.4, check 7). `bundle.json` is held to its own format, with older derivations kept frozen (check 6). The record's history stands beside the verdict and never changes it (§6.7).

**The contract versions a checker knows.** The reference knows `0.2.0` and `0.3.0` [verify.js:59]. 0.3.0 is 0.2.0 plus a record's links (§2.5).
- A record **carrying at least one link** MUST declare a contract version at or after 0.3.0, or check 8 fails (`relations_need_newer_contract`).
- "At or after" reads the declared value as three parts of decimal digits, `^([0-9]+)\.([0-9]+)\.([0-9]+)$` in full, each compared as a number, most significant first [verify.js:63-70]. A value that is absent, not a string, or not of that form is not at or after anything.
- A record **declaring a version the checker does not know** is at most `partial`: check 8 is `not_checked`, `contract_unknown`, whatever that version adds not checked; a failure in check 8 still fails (the design session, 15 Nov) [verify.js:525-532].
- "Knows" compares the declared string exactly with the known list. So `0.03.0` is at or after 0.3.0 (its links are allowed) and still not known (`contract_unknown`). A value that is not a string is unknown.
- A record with no `contractVersion` member is *undeclared*: nothing turns on it, except that it may carry no links.

The numbers that exist today:

| Version | What it versions | Today | Where |
|---|---|---|---|
| contract | this document's rules | 0.3.0 (this draft), provisional; 0.2.0 (draft 0.2) | the record's `contractVersion` [verify.js:59] |
| `schemaVersion` | one kind's record shape | `symposium_session` 1.3.0 and 1.4.0; `source_capture`, `reading`, `model_snapshot` 0.1.0 | the record [kinds.js:65-75, 87-92, 104-109, 121-126] |
| `bundleVersion` | the bundle format and its frozen projection | 0.1, 0.2, 0.3 | `bundle.json` [kernel.js:25] |
| profile version | a kind's checks | debate 0.2.0 runs; 0.1.0 and 0.2.0 held frozen | [profile.js:34, 492-495] |
| checker version | the reference checker | 0.6.0, live since 21 Nov (0.5.0 from 16 Nov); 0.7.0 built in stop 5b, not live (G27, G32) | [verify.js:39; releases.json] |
| generator version | the bundle generator | `aeiiea-bundle` 0.2.0 | [bundle.js:26] |
| map version | the commit-to-snapshot map | 0.1 | [resolve.js:26] |
| inventory format | the witness inventory | 1, by its line grammar | [PROCEDURE.md:113] |
| witness policy | the pinned trust for one authority | `formatVersion` 1 | [policy.json] |
| storage layout | the key and day-file layout | 1 | [layout.js:13] |

`bundleVersion` chooses only which frozen projection `bundle.json` is compared against, never which checks run [kernel.js:10-14]. A record's `schemaVersion` chooses only the shape the record is read in, never which checks run [verify.js:376-383].

### 1.5 Relation to other documents

- **Draft 0.2** (`CONTRACT_SPEC_V0_1.md`) is kept as written: the contract 0.2.0 as the code stood before the core sitting, and the record of the first outside reads. Where it and this draft differ, this draft follows the code at `b72fc655`, and each difference is a known gap's decision, listed at the end.
- **`PORTABLE_BUNDLE_V0_1.md`** stays the design record of 11 Oct. §6 replaces it for the rules (G12).
- **`ARTIFACT_CONTRACT.md`** keeps the identity layer's history. Its sentences that said more than any writer did are amended there with dated notes, the old words kept (stop 2, 10 Nov; stop 4, 14 and 15 Nov; stop 5a, 18 Nov) [ARTIFACT_CONTRACT.md:5-8, 41-53, 54-68, 71-88, 137-148, 223-234, 242-247, 307-311]. §2 to §5 restate what holds.

---

## 2. The record

### 2.1 Bytes and JSON

A record is one JSON object (RFC 8259), stored as UTF-8 bytes. Every JSON file a checker reads (the record, the index line, `bundle.json`, the instrument snapshot, the custody file) is read **strictly** (G10, decided 28 Oct; G30; stop 1, 29 Oct) [json.js:1-76]:
- **Bytes that are not valid UTF-8 are refused,** never decoded with U+FFFD in their place (s16).
- **A byte-order mark is refused.** The UTF-8 mark `EF BB BF` decodes to the character U+FEFF, which JSON does not take as whitespace (n52) [json.js:20-25].
- **A member name written twice in one object is refused,** at any depth. Names are compared as JSON reads them, escapes undone, so `"a"` and `"a"` are the same name (s15) [json.js:27-52].
- **The file MUST be an object.** An array, `null`, a number, a string or `true` is refused as "not a JSON object", so each file's own check names it (s08 to s14) [json.js:54-63].
- **Numbers are IEEE 754 doubles.** `9007199254740993` reads as `9007199254740992`, and a 30-digit integer as the nearest double. Values are compared as doubles (p04).

A file that is present and reads by these rules is **readable**. Anything else is unreadable, and the reason is one of: absent, not valid UTF-8, does not parse, not a JSON object, names a member twice [json.js:71-76]. The checksum list is text, not JSON, and is read as §6.2 says.

### 2.2 The identity fields

Every record MUST carry the seven identity fields, each a non-empty string. Its index line MUST carry the same seven with identical values [verify.js:179-192; ARTIFACT_CONTRACT.md:39-40].

| Field | Rule |
|---|---|
| `artifactType` | a registered kind (§2.3) |
| `schemaVersion` | one of the versions its kind lists; written as three decimal numbers, `^[0-9]+\.[0-9]+\.[0-9]+$` |
| `sessionId` | names the run that made the record (§2.6). The new kinds fix its form: `cap_<ms>_<8 hex>`, `read_<ms>_<8 hex>`, `msnap_<ms>_<8 hex>` [80aa1dee.schema; 96e6ac72.schema; 18e3b827.schema] |
| `source` | the producing system; for a registered kind, one of the kind's sources |
| `origin` | `synthetic` or `organic`, fixed by the source where the source is known (§2.8) |
| `intent` | what the record represents |
| `createdBy` | how it was produced (the debate harness writes `http-api`, `batch-runner` or `unknown`) |

Two more fields, required by some kinds' versions:
- **`contractVersion`**, the contract version the record was made under (§1.4), `^[0-9]+\.[0-9]+\.[0-9]+$`. Required by `source_capture`, `reading` and `model_snapshot` 0.1.0, and by `symposium_session` 1.4.0.
  - A kind's schema requires a version of that form, and nothing more. Which versions a record may declare, and what its links need, is §1.4's one rule, never repeated in a kind's schema (stop 5a's outside read, ChatGPT F3 and Codex 9; the owner, 19 Nov).
  - The debate harness writes `0.3.0`. So a 1.4.0 debate with no links declaring `0.2.0` passes, and one declaring a version the checker doesn't know is at most partial (§8.5).
- **`exportedAt`**, a debate's sealed time (§2.7), in exactly the form `YYYY-MM-DDTHH:MM:SS.sssZ`. Required by `symposium_session` 1.4.0 [adc721c0.schema].

Two optional fields are reserved and constrained when present:
- `accessPolicy` MUST be one of `public`, `community`, `paid`, `private`;
- `ownerId` MUST be a non-empty string.

A bundle reports `accessPolicy` as its `disclosure`, `public` when absent [kernel.js:164, 242].

**Patterns.** Every pattern here is an ECMAScript regular expression with the `u` flag, matched as an unanchored search; the published patterns anchor themselves [json-schema-subset.js:80]. `$` matches only at the very end of the string, never before a final newline. Python's `re` differs, so use `fullmatch`, or `\Z`. The schemas' `minLength` counts code points [json-schema-subset.js:74].

### 2.3 The registry of record kinds

One row per kind of record (G1, G2, G5, G6; stop 2, 10 Nov; `live` and `profile: none` from stop 4, 14 Nov; `sealedKeys` from stop 5a, 17 Nov) [kinds.js:1-49]. A row names:
- `type`, the `artifactType`, sealed into every record of the kind. A name once used is never reused;
- `live`: true when the kind is on the live site (the writer stores it, the exporter bundles it, the Explorer serves it); false when only the checker reads it;
- `filenamePrefix`, the filename's first part (§4.2);
- `slugFrom`, the body field the filename's slug comes from, or none;
- `runTypes`, the kind's own run types, the third part of every key of the kind (§4.3);
- `sources`, each source that writes the kind, and its origin class;
- `profile`, the profile the kind is checked under and its version; or `none`, in so many words: the kind is checked by the core alone, by design (§6.5);
- `schemaVersions`, every version the kind has published, each with its two schemas by fingerprint;
- `sealedKeys`, the version from which the kind's records are named from the record itself, and the field holding the sealed time; or none (§4.2);
- `registered`, the date.

**Rules.**
1. A row is never removed, and its pins never change. A change is a new version beside the old [kinds.js:46-47].
2. A record is read by the schema pair its own sealed `schemaVersion` names in its kind's list. A version the list does not hold is refused (§6.4, check 7).
3. A new version adds its own pins; nothing is removed [kinds.js:30-35].
4. `sealedKeys` is never moved back once a record is stored under it [kinds.js:36-43].
5. A row naming a profile the checker does not hold is not `none`: its records are reported `profile_missing`, `partial` [kinds.js:25-29].
6. Only the checker reads every row. The writer, the exporter, the Explorer and the Readout read the live rows; a kind not live is refused everywhere else [kinds.js:15-20, 196-201; adapter.js:80-82].

**The registry at this draft** [kinds.js:56-130]:

| `type` | live | prefix | slug from | run types | sources (origin) | profile | versions: envelope, index line | sealed keys | registered |
|---|---|---|---|---|---|---|---|---|---|
| `symposium_session` | yes | `symposium` | `metadata.topic` | `runtime`, `calibration`, `canonical` | `symposium` (`synthetic`) | `symposium-session-assurance` 0.2.0 (Annex A) | 1.3.0: `bcef5b90…`, `bdb07eb7…`; 1.4.0: `adc721c0…`, `bdb07eb7…` | from 1.4.0, `exportedAt` | 2026-03-13 |
| `source_capture` | no | `source-capture` | `capturedFrom.publisher.label` | `capture` | `agora` (`organic`) | none | 0.1.0: `80aa1dee…`, `e933fed8…` | none | 2026-11-14 |
| `reading` | no | `reading` | none | `reading` | `atlas` (`synthetic`) | none | 0.1.0: `96e6ac72…`, `2a00ddfd…` | none | 2026-11-14 |
| `model_snapshot` | no | `model-snapshot` | `capturedFrom.repository` | `capture` | `agora` (`organic`) | none | 0.1.0: `18e3b827…`, `bad850a6…` | none | 2026-11-14 |

A source mapped to a class without a kind of its own: `evaluation_engine` (`synthetic`) [kinds.js:134]. A source that no row and no such entry names is not constrained [kinds.js:175-181].

### 2.4 The body

Everything else in a record is its body. The body is governed by the kind's schema for the record's version, and by the kind's profile where it has one, never by the core (the rule of thumb, on the first page).

**Where a body names a file by its fingerprint** (a capture's list of originals; a reading's locator, the page and line or the table, column and row where a value was read), it names one the record links to, directly or through a receipt it links to. A locator is keyed by the fingerprint of the **original** it points into, not of the receipt (Atlas/Agora's second read, adopted 14 Nov). That agreement reads two records' bodies, so it is a kind's profile's work, never the core's. No profile reads a receipt or a reading yet, so a core-only pass names it among what is not established [verify.js:621-624].

### 2.5 A record's own links

A record's links are what it was made from, or what larger whole it belongs to, named inside its sealed bytes by fingerprint (G23; stop 4, the design session's answer 2, 14 Nov, revised the same day after Atlas/Agora's read of the shapes; contract 0.3.0, 15 Nov) [kernel.js:27-48].

**The shape.** The member `relations`, at the record's top level:
- **Absent, or an empty list:** the record carries no links. The two mean the same [kernel.js:37-41].
- **Otherwise** it MUST be a list of links, and the record carries links. Anything else under that name, `null` included, is malformed: check 8 fails it, `relations_malformed`. `null` is not an empty list (the design session, 22 Nov, correcting its own note of that day; a vector holds it, §8.5).

Each link MUST be an object with exactly two own members, `type` and `target`, and nothing else:
- `type` is `derivedFrom` (made from) or `partOf` (belongs to a larger whole). The two are closed: a new core type is a new contract version. Any other meaning a relationship carries (about, cites, concerns, subject) belongs in the kind's body [kernel.js:35];
- `target` is an object with exactly one own member, `sha256`: a string, `sha256:` followed by 64 lowercase hex digits, the SHA-256 of the target's exact bytes. Nothing else goes in the target: a location can go stale, and a store finds a target by its fingerprint.

**A link's identity is the pair (`type`, `target.sha256`).** The same pair twice in one record is malformed. Two links of different types may name one target (s46) [verify.js:424-431].

**Order.** The links are read in the record's own order. `bundle.json` derives them in that order, and check 8 reports the first failure in that order (§6.4, check 8).

**The contract.** A record carrying a link MUST declare a contract version at or after 0.3.0 (§1.4).

**What a checked link establishes, and what it does not** (the outside read of stop 4, F2; the design session, 14 Nov):
- it establishes that the bytes the bundle carries under the target's fingerprint hash to that fingerprint;
- it does not check the target as a record. The target may be any file (an original page, a receipt, another record), and none of its own seal, line, schema, links or kind is checked; a checker MUST NOT follow links into other bundles;
- it does not establish that the record really was made from the target, nor what the target says.

**The kinds' own rules for links,** in their schemas and never checked by the core:
- a **receipt** (`source_capture`) names its originals in its body, `originals`, each by fingerprint. The list may be empty: a refusal or a transfer cut off keeps nothing, so names nothing and links nothing. Its links are `derivedFrom`, one to each original; that every original is linked and every link names an original is the kind's rule, not checked [80aa1dee.schema];
- a **reading** links to at least one receipt, each link `derivedFrom`, never straight to an original, so a chain can be followed where an original cannot be served. The schema requires one link at least (`minItems: 1`); that each target is a receipt is the kind's rule, not checked [96e6ac72.schema];
- a **model snapshot** has no rule for links [18e3b827.schema].

What others say about a record is not a link of it (§9.3).

### 2.6 Identity (stop 5a, live since 21 Nov)

The design session's answer 3 of 17 Nov, written into `ARTIFACT_CONTRACT.md` on 18 Nov and said exactly on 19 and 20 Nov, each sentence held by a test [ARTIFACT_CONTRACT.md:41-53; contract-sentences.test.js:36-71]:
- **A record is its sealed bytes.** Its seal, the SHA-256 of its exact bytes, is its identity. From the debate's 1.4.0 its name is made from it (§4.2).
- **A `sessionId` names the run that made a record,** and one run may make several: a debate may be exported more than once, and each export is its own record. Two records may share a `sessionId`; no two share a seal. The rule that `sessionId` is globally unique, as `ARTIFACT_CONTRACT.md` first wrote it, was never so.
- **"The same save, tried again"** is the same key and the same bytes, whatever day it is admitted again: stored once, its line appended once. Where the record is stored already, its line is looked for in every day file of its kind, and a filing found is its line, never filed again (the owner, 19 Nov; §5.4).
- **`canonical`, as it holds** [ARTIFACT_CONTRACT.md:223-234]. At most one record per (`artifactType`, `sessionId`) has run type `canonical`:
  - the writer checks this before writing, and refuses a second, different canonical record of a session; the same key and seal is the same save tried again;
  - within one writer process, canonical saves of one session are made one at a time;
  - two writer processes saving one session at the same moment are not guarded against. No producer does that today, and a create-only claim comes when one can;
  - a canonical record must also pass the debate profile's run rule before it is written (Annex A.5). Of its content, canonical promises that rule and nothing more: the checker's other checks (its instrument block, the commit it names) are read after, and a canonical record can still fail them (19 Nov) [contract-sentences.test.js:124-131];
  - a checker sees one record, and does not check uniqueness.

  [contract-sentences.test.js:112-123]

### 2.7 A record's two times (stop 5a, live since 21 Nov)

The design session's condition of 17 Nov [ARTIFACT_CONTRACT.md:71-78; contract-sentences.test.js:72-81]:
- **The sealed time** is when the record says it was made, inside its bytes. For a debate from 1.4.0 it is `exportedAt`, and the record's filename is made from it (§4.2).
- **The admission time** is the index line's `timestamp`: when the archive admitted the record, the first attempt's time, held across a retry. The day file the line goes in is named from it (§5.2).

They are two times, and nothing assumes they agree. Nothing reads a date from a filename. A record admitted again on a later day keeps its first line, and so its first admission time (§5.4). A record sealed just before midnight and admitted just after has its name on one day and its line in the next day's file, and every reader finds it (s50).

### 2.8 Origin classes

Every record names one of two classes in `origin`, and each source is fixed to one class [ARTIFACT_CONTRACT.md:92-105; kinds.js:175-186]. A record whose source is known MUST name its source's class: the kind's schemas fix it, and the writer refuses anything else [origin.js:8-27].

**The rule for now** (the design session, 14 Nov): *organic* is the world's bytes and our receipt of them; *synthetic* is anything our systems made from them (a passage picked out, a sum computed, a model's reading). A receipt is `organic`; a reading is `synthetic`, with its own source, `atlas`, never the capture's, since a derived record uses a source of its own. How a reading was made (quoted word for word, computed by code, read by a model or a person) goes in its body, versioned with its schema.

**No third class in 0.3.0** (the owner, 18 Nov; Q3): the rule above stands. A class added later would be a new contract version, every record kept reading its own way.

### 2.9 What is not in the record

The run type, the key, the seal and the admission time are not in the record. They are in its index line (§5.1). A debate's sealed time, from 1.4.0, is in the record.

---

## 3. The seal

**3.1 Which bytes.** The seal is computed over the record's exact stored bytes and over nothing else. No one who checks a seal canonicalizes, excludes or re-serializes anything [verify.js:162-177]. The same JSON value written with a final newline, or with other spacing, is a different record (n12, n13).

**3.2 Serialization (the writer's rule; a checker never repeats it).** The reference writer reads the caller's object once into a plain JSON copy, and writes `JSON.stringify(copy, null, 2)` [admit.js:56-64, 110-115]. That means:
- members in the copy's order;
- two spaces of indent;
- ECMAScript's number and string formatting;
- no final newline;
- UTF-8.

What JSON cannot carry (an `undefined`, a function) is not in the copy, and the seal is over exactly the bytes written [ARTIFACT_CONTRACT.md:137-148; contract-sentences.test.js:93-102]. Another writer MAY write other JSON bytes; its seal is over whatever it stored.

**3.3 The hash.** SHA-256 (FIPS 180-4) of those bytes [admit.js:115; hash.js:10-12].

**3.4 The encoding.** The text `sha256:` followed by the 64 lowercase hexadecimal digits of the digest [hash.js:14-17; bdb07eb7.schema]. A checker compares the encoded strings exactly [verify.js:173-175]. Upper-case hex is a different string, and it fails (n14).

**3.5 Where the seal is carried.** In the `sha256` member of the record's index line [admit.js:145]. It is never carried in the record itself.

**3.6 By hand.** Run `sha256sum <record>` or `openssl dgst -sha256 <record>`. The hex printed MUST equal the line's `sha256` after its `sha256:`.

**3.7 What a match establishes.** That these bytes are the bytes the line commits to, and nothing more: not who wrote either one, nor when. The record and its line are kept in one custody (§9).

---

## 4. The key and the filename

### 4.1 The key

```
<artifactType>/<schemaVersion>/<runType>/<filename>
```

[layout.js:23-25; admit.js:131]

- `artifactType` and `schemaVersion` are the record's; `runType` is given by the caller at save, one of its kind's (§4.3).
- **A key is relative, always** (stop 5a, unit 3; the outside read of the write side, Codex 8; 18 Nov). It is the same in every store, as the writer returns it and as the index line names it. A store's own prefix is added at the store's edge, to the object's name alone, and every reader adds it back the same way [admit.js:83-85; s3.js:9-12, 170-172]. The archive's prefix today is empty.
- A bundle's custody file may still state a `keyPrefix`, and check 5 reads it (G8; §6.4).

### 4.2 The filename

**Two rules, chosen by the record's kind and its own version** (stop 5a, the design session's answer 2, 17 Nov) [kinds.js:222-237]:
- **The sealed rule** applies when the kind's row names `sealedKeys` and the record's `schemaVersion` is at or after the row's `fromVersion`. Today only debates from 1.4.0 take it.
- **The session rule** applies to every other record of a registered kind: every debate sealed at 1.3.0, and the kinds not live.
- **Neither rule applies** when no kind is registered for the type, or the version is not of the form `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`. "At or after" compares the three parts as numbers. **A writer of contract 0.3.0 names only registered kinds:** it refuses a type no kind registers before naming it (§5.4, step 3, `kind_unknown`). How the historical helper names such a type is below (22 Nov).

**The sealed rule** [kinds.js:239-259]:

```
<filenamePrefix>-<slug>-<seal16>-<sealedTime>.json
```

- `filenamePrefix` is the kind's (§2.3).
- `slug` is as below.
- `seal16` is the first 16 hex digits of the record's own seal (§3).
- `sealedTime` is the value of the row's `sealedAt` field in the record (for debates, `exportedAt`), with every `:` and `.` removed.

The sealed time MUST be a **real instant in exact form**:
- it matches `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`;
- it names a real day and time of the proleptic Gregorian calendar: month 01 to 12, a day that exists in that month (29 February only in a leap year), hour 00 to 23, minute and second 00 to 59. So `24:00:00.000` and a leap second `:60` are not real instants, and year `0000` is;
- in ECMAScript, `new Date(v).toISOString() === v` [kinds.js:246-251].

So the same record saved again, by any writer at any moment, gets the same name, and a checker rebuilds the whole name from the record's bytes (§6.4, check 5). Vectors s47 and s51 [contract-sentences.test.js:82-92].

**The session rule** (every record stored before stop 5a, and every not-live kind's) [layout.js:43-54; admit.js:127-129]:

```
<filenamePrefix>-<slug>-<idTail>-<time>.json
```

- **idTail** is the part of `sessionId` after its last `_`, the whole id when it holds no `_`. When that part is empty, it is the last 16 characters of `sessionId`.
- **time** is the admission time (§2.7) with every `:` and `.` removed: the first attempt's time, held across a retry, since stop 5a. A session-rule record admitted again on another day is another name, so another record: only the sealed rule makes the same save the same name on any day. Before 16 Oct 2026 the filename's time and the line's `timestamp` came from two clock readings, so the 5,016 older records' times can differ by some milliseconds (G13).

A checker does not rebuild a session-rule name: it takes the name of the record file the bundle carries (check 5).

**The historical helper, and the older kinds' prefix** (written 22 Nov, after the outside checks of 22 Nov) [layout.js:43-54]. The writer's helper of the session rule, `artifactFilename`, also names a type that no kind registers. That is how names were made before the registry (10 Nov), and the filename vectors f01 to f06 follow it. For such a type the prefix is the type with one trailing `_session` removed, then every `_` made `-`: `web_crawl_session` gives `web-crawl` (f02), and `ocr_document` gives `ocr-document` (f03); a type that is absent or empty gives `artifact`. Everything else is the session rule as above. No writer of contract 0.3.0 uses this prefix, since it names only registered kinds.

**The helper's other inputs** (22 Nov, read from the code; untested, §8.5) [layout.js:23-25, 43-54, 73-75]. The helper checks none of its inputs' forms:
- **The save time** is used as given, with every `:` and `.` removed. A malformed time still makes a name (`not a time` gives `…-<idTail>-not a time.json`), and so does one that is not a real instant (`2026-02-30T25:61:61.000Z` gives `…-2026-02-30T256161000Z.json`). A save time or a `sessionId` that is not text refuses: the helper stops and makes no name, as it does for a slug value that is not text (f06). The vectors' `dayFile` is `manifest/<artifactType>/` and the save time's first ten characters, whatever they are, as the lab's adapter for the vectors makes it (`assurance/outside-checkers/reference-adapter.js`, the builder's branch).
- **An absent or empty `artifactType`** gives the prefix `artifact`, while the key's first part and the day file's path take the value as text: absent gives the key `undefined/<schemaVersion>/<runType>/<filename>` and the day file `manifest/undefined/<day>.jsonl`; `null` gives `null/…` and `manifest/null/…`; the empty string gives `/<schemaVersion>/…` and `manifest//<day>.jsonl`.
- **A registered kind at a version the sealed rule takes** (a debate at 1.4.0) still gets the session rule's name: the helper is not given the version, which only the key carries.

A writer of contract 0.3.0 reaches none of these: its time is its own admission time (§2.7), it refuses a type no kind registers (§5.4, step 3), it names a record the sealed rule takes by that rule, and it refuses a name that is not safe (below).

**The slug** (G6; stop 2) [kinds.js:203-220, 255]:
1. Read the field the row's `slugFrom` names: a dotted path of own members. If any step of the path is not an object, or lacks the member, the value is absent (step 2).
2. If the value is absent, `null`, `false`, `0` or the empty string, the slug is built from the literal word `session` (22 Nov: the word, never the session's id). If it is a string, the slug is built from it. Any other value (a non-zero number, `true`, an object, a list) refuses the save: nothing is stored (f06). A checker fails such a record's sealed name with `key_mismatch`.
3. Replace every maximal run of characters that are not among the 62 ASCII letters and digits with one `-`. Only ASCII letters count as letters here. `é`, `ß`, `ſ` (U+017F) and the Kelvin sign `K` (U+212A) are all replaced, even where a language's case-insensitive matching would read the last two as `s` and `k`. A slug may begin or end with `-`.
4. Keep the first 40 characters, then lower-case them (all are ASCII by then).

**A safe name.** The writer refuses a filename under either rule that is longer than 200 characters, holds `..`, or does not match `^[A-Za-z0-9][A-Za-z0-9._-]*\.json$` (the outside read of the write side, F2, 16 Nov) [layout.js:61-67; admit.js:130].

The filename vectors f01 to f06 (in `conformance-v0.1/vectors.json`) are the historical helper's: the session rule, with the older kinds' prefix for a type no kind registers (f02, f03), and a slug that is not text refused (f06).

### 4.3 Run types, per kind

Each kind names its own run types in its registry row (§2.3; G2, stop 2). The writer refuses any other [adapter.js:37-47], each kind's index-line schema enumerates its own [bdb07eb7.schema; e933fed8.schema; 2a00ddfd.schema; bad850a6.schema], and the exporter's key shape is built from the live kinds' [export.js:36-39].

For `symposium_session`:
- `runtime`: an ordinary run, the default;
- `calibration`: a run made to calibrate the instrument; the code has no further rule for it;
- `canonical`: the run sealed as the session's settled result (§2.6). Its record-alone rule is Annex A.5.

For `source_capture` and `model_snapshot`, `capture`; for `reading`, `reading`.

### 4.4 The exporter's key shape

An exporter refuses a key unless it matches the shape below and names a live kind with one of that kind's own run types [export.js:36-39, 145; kinds.js:188-201]. Today the run-type group is `(runtime|calibration|canonical)`.

```
^[a-z][a-z0-9_]*\/\d+\.\d+\.\d+\/(<the live kinds' run types>)\/[A-Za-z0-9._-]+\.json$
```

A checker does not use this shape; it uses check 5.

---

## 5. The index

### 5.1 The line

An index line is one JSON object, written with `JSON.stringify` (no whitespace) and followed by one line feed (LF) [admit.js:133-149, 159-160; held.js:422-436].

| Member | Content | Required |
|---|---|---|
| `timestamp` | the admission time (§2.7). The writer writes `YYYY-MM-DDTHH:MM:SS.sssZ`; the schema allows `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$` | yes |
| the seven identity fields | copied from the record | yes |
| `runType` | one of the kind's run types (§4.3) | yes |
| `key` | the key, relative (§4.1) | yes |
| `sha256` | the seal (§3) | yes |
| `summary` | the producer's free description (§5.5), an object | no |

The writer writes the members in the order `timestamp, artifactType, runType, sessionId, schemaVersion, source, origin, intent, createdBy, key, sha256, summary` [admit.js:134-147]. A reader MUST NOT depend on member order. `JSON.stringify` escapes every control character, so a line holds no LF inside it: one record, one line.

**A timestamp names a real day only when the whole of it has the line schema's form and names a real day and time** (G28, stop 1, 29 Oct; **decided strict on 22 Nov**, after the outside checks of 22 Nov) [datetime.js:27-36]:
- the whole timestamp MUST match `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`;
- its first nineteen characters, `YYYY-MM-DDTHH:MM:SS`, MUST be a real day and time, as for the sealed time (§4.2).

Otherwise it names no day. Check 3 then skips step 5, check 6 fails `kernel_underivable`, and the walk of §7.6 refuses at step 1. The pattern alone lets `2026-02-30T25:61:61Z` through, and the second rule refuses it (s03, s04).

**Built in checker 0.7.0** (the builder's `7ca6ca69`, not live; s88 to s90, 22 Nov), for checks 3 and 6 and the walk's step 1; the writer keeps its own check. **Until 0.7.0 goes live,** the live reference reads the first nineteen characters alone, whatever follows: a line real for nineteen characters and malformed after them names its day there. Both outside checkers read the whole form. Every line in the archive has the whole form, so no stored result moves (the design session, 22 Nov).

### 5.2 The day's file

```
manifest/<artifactType>/<YYYY-MM-DD>.jsonl
```

The date is the first ten characters of the line's `timestamp`, the admission time's UTC date [layout.js:73-75; s3.js:229-231]. A store's prefix is added at its edge (§4.1). A reader finds a line's day file from its `timestamp`, never from a filename [kernel.js:69-85].

The file is UTF-8 text holding one line per record, each ending in LF, so a complete file ends in LF [snapshot.js:18-22, 57].

### 5.3 Ordering

**Within a day file**, lines are in the order they were appended: each append adds its line at the end of the file as read. Nothing else is ordered. Two writers' timestamps can appear out of order in one file, since a writer that had to retry appends after one that started later.

**Across day files**, readers list them by name, which sorts them by date.

**A record is stored before its line is appended** [held.js:422-436]. If the append fails, a stored record has no line. No line seals such a record, and no bundle of it passes. The archive's own check reports it as unindexed, and nothing gives it a line silently (§5.6).

### 5.4 Admission, storing and filing (stop 5a, live since 21 Nov)

Built in stop 5a, from three sources:
- the outside read of the write side (F1 to F5, 16 and 17 Nov) and the design session's answers of 17 Nov;
- stop 5a's own outside read and its re-reads, 19 and 20 Nov (`52-stop-5a-outside-read-prompt.md` and `52-reports/` on the design branch);
- the owner's decisions of 18, 19 and 20 Nov.

It has been live since 21 Nov [releases.json]. A checker never runs these steps. They are what the archive promises about what it holds, and what a writer of records must do to keep those promises.

**The writer's four promises** (the design session, 19 Nov). After every step of a save, under every accident below, the fault walk (`symposium/src/test/storage-fault-walk.test.js`) holds both writers and two kinds of record to them:
1. the bytes stored are the bytes sealed;
2. one line per record, equal to the admitted one, and every other line's bytes untouched;
3. the record's exact bytes and its line are kept from admission until both writes are confirmed;
4. one canonical record per session (the debate kind's rule).

**What the writer guards against, and where the line is drawn** (`SECURITY.md` §5; the owner, 18 and 20 Nov):
- **It guards against accidents.** These are an answer lost and a save tried again, a crash in the middle of a save, and two saves of one record, or of one session, in one process. They also include bad or changing input from its caller, a damaged day file, and the record's bytes changing between their seal and a write.
- **It guards a byte changed at its boundaries:** where its bytes meet the store, the recovery folder or a read-back, each is hashed against the seal. A fault inside its own memory between two checks, or code in its own process acting against it on purpose, is caught afterwards, by the checker and by each go-live's check of the whole archive.
- **Across two writer processes nothing here is enforced.** None writes beside the debate harness today. The one decision across processes will be the store's own conditional writes, at the stop that brings a second producer [ARTIFACT_CONTRACT.md:48-53].

**Admission.** Before anything is written, every save passes these steps, in order. Each refusal has its own code and writes nothing [admit.js:89-162; adapter.js:37-107]:
1. **One plain copy.** The caller's object is read once, through JSON, and every later step reads that copy and never the caller's object. If it is not a JSON object, the code is `not_plain_json`.
2. **The run type** is one its kind names: else `run_type_refused`.
3. **The envelope** passes the writer's own checks:
   - each identity field is a non-empty string: else `identity_field_missing`;
   - `schemaVersion` has three numbers: else `schema_version_malformed`;
   - the kind is live: else `kind_not_live` or `kind_unknown`;
   - `origin` is its source's class;
   - the reserved fields are valid where present.
4. **The `sessionId` can name a bundle's folder:** text, not empty, with no `/`, `\`, NUL or `..`. Else `session_id_unsafe` [bundle.js:66-71].
5. **The admission time** is now, or, on a retry, the first attempt's. A time given that is not a real instant in exact form is `attempt_time_malformed`.
6. **The record's version** is one its kind lists, else `schema_version_unlisted`. The record MUST pass that version's published envelope schema, else `record_schema_refused`.
7. **The bytes and the seal,** as §3, made once.
8. **The name.** The slug must be text or nothing, else `slug_not_text`. Under the sealed rule the sealed time must be a real instant in exact form, else `sealed_time_missing`. The name must be safe, else `key_unsafe`.
9. **The line,** made from the same copy, with `summary` read once through JSON. It MUST pass the version's published line schema, else `line_schema_refused`.
10. **The kind's record-alone run rule,** where its profile has one. For debates this is the `run` check, Annex A.5. A record it fails is refused with that check's own code (`stop_reason_absent`, `canonical_abnormal_ending`, `canonical_unsettled`): the archive keeps finished debates (the owner, 17 Nov).

So the archive admits no record the checker would fail on its shape, its name or its record-alone run rule [contract-sentences.test.js:103-111].

**The write-ahead copy** (stop 5a's second fix round, 19 Nov; Codex's last re-read, 20 Nov) [held.js:271-334]. At admission, before the first wait, the writer writes two files to its own folder, readable by the owner alone. One holds the record's exact bytes, the other its line. Each is written on its own and read back:
- the record's copy is hashed against the seal. If it doesn't match, it is written again from the admitted record; if it still doesn't, it is removed, and the failure says so (`recovery_copy_altered`), never leaving a copy under a seal it doesn't match;
- both files are removed once the record and its line are both confirmed stored.

A copy that cannot be made counts as the recovery folder failing. A batch then stores that one record, the only place left to keep it, and starts no other run. The web export runs on, its download being the record's lasting copy (the owner, 20 Nov). **"Nothing finished lost", exactly** (19 Nov): a finished debate is lost only if the store, the recovery folder and the browser's download all fail, and the server restarts before the debate is exported again.

**Storing the record.** The upload is **create-only**: it succeeds only where nothing is at the key [s3.js:164-200; local.js:115-160; held.js:155-180]:
- **The bytes are checked against their seal just before every write,** the writer's own retries included: else `save_altered`. On S3 the upload carries the seal as its SHA-256 checksum, so the store itself refuses bytes that changed after that check. Locally, the temporary file is read back and hashed before it takes its name.
- **Nothing there:** the record is stored.
- **The key is taken:** the stored bytes are read back and hashed against the seal.
  - The sealed bytes are this record, stored already. The save goes on to look for its line.
  - Other bytes are refused with `stored_differs`. Nothing else is written, never a new key and never an overwrite.
  - A stored object that cannot be read back as bytes is `read_back_unavailable`.
- **The store refuses the condition** (it cannot write create-only): `conditional_write_unsupported`. The writer refuses rather than uploading without the condition.

**A day file is read as the writer writes it** (stop 5a's second and last fix rounds, 19 and 20 Nov) [admit.js:164-233]. A day file is read, compared and appended to as bytes, never decoded and written back: an append is the bytes read plus the new line, so no byte of another line can change. A row is trusted only as the writer would have written it:
- a JSON object whose bytes are exactly `JSON.stringify`'s of it;
- of the file's own kind;
- its `timestamp` a real instant, on the file's own day;
- valid by the line schema of its own record's version.

The file is **damaged** if it holds any other row (`day_row_invalid`), bytes that are not UTF-8 (`day_file_not_utf8`), or a last row without its LF (`torn_tail`). Every decision of the writer's that rests on a damaged file is refused, never made around the row. A canonical search that meets one refuses the canonical save (`canonical_check_incomplete`) [held.js:411-420]. Read against the whole archive on 20 Nov, every one of its 5,016 lines is byte for byte the writer's serialization, on its own file's day (the review session).

**Filing the line: one decision per record** (the same save whatever day it is admitted: the owner, 19 Nov; said exactly in `ARTIFACT_CONTRACT.md` on 20 Nov) [held.js:422-500; admit.js:226-253; ARTIFACT_CONTRACT.md:41-53; contract-sentences.test.js:59-71]:
1. Within one writer process, saves of one record key are made one at a time. Canonical saves of one session are serialized around them.
2. Where the record was stored already with these bytes, its line is looked for in **every day file of its kind, whatever the times**. A row naming the record's key is one of three things, in this order of precedence:
   - **a conflict** (`line_conflict`): any row naming the key that is neither of the two below, whatever its seal. The row there is kept, and nothing is appended. A conflict anywhere outweighs everything else;
   - **the same line**, byte for byte: the same save tried again;
   - **a filing**: this record's line with only its `timestamp` another. That is the same record admitted before. The earliest filing found is the record's line: it is never filed again, and the save answers with it, its time the first filing's.
3. Otherwise the line is appended to the admission day's file, conditionally, never otherwise [s3.js:112-162]:
   - read the whole file, with its version tag (in S3, its ETag), or learn that it does not exist;
   - judge it by the rows above: a damaged file, a conflict, the same line or a filing ends here as they say;
   - upload the bytes read followed by the new line and LF, conditional on the version read (`If-Match`), or, for a new file, on its absence (`If-None-Match: *`);
   - if the store answers that another writer got there first (HTTP 412, or 409 for a write in progress), start again at the first step, at most five attempts with a short pause between them [s3.js:108];
   - refuse, and never upload without the condition, where the store refuses conditional writes (`conditional_write_unsupported`), the file was read without a version tag (`no_version_tag`), or it kept changing through all five attempts (`kept_changing`).

   The local writer, used in development, takes the day file's lock instead of the store's condition, with the same steps (G15) [local.js:62-113].

**A day file set aside: the owner's remedy** (stop 5a's last fix round, 20 Nov) [`symposium/src/server/storage/set-aside.json`; admit.js:209-215; `SECURITY.md` §1]. An index file is never edited, and a refusal nobody can clear is the brittle kind:
1. The owner clears a damaged day file by listing it in the writer's set-aside list, beside the writer's code. Each entry gives the file's path, the SHA-256 of its exact bytes, the reason, who listed it, and the day, in a reviewed commit that a promotion takes live.
2. The writer's searches then read its valid rows alone, and nothing is appended to it again (`day_file_set_aside`). A file whose bytes have changed since it was listed is no longer set aside.
3. If the file is the day's own, that day's saves are refused until the next UTC day. They are then made again, and one of a record already stored finds it and files its one line.

The archive's own check still reads every row: setting a file aside never shows that a row it skips was never a filing. The list is empty today. A checker of a bundle never reads it, since a bundle carries one line.

**Trying again, and what stops a batch** [held.js:22, 466-512]. The whole save is tried up to three times with the same admitted bytes, name, time and line. A record refused on its own account fails only its run, and a batch runs on past it. That is its content refused at admission, a second canonical record of its session, a conflicting row, other bytes at its key, or its bytes changed before the write. Every other failure stops a batch: the store's, the recovery folder's, or a state not known. Each failure says whether the record and the line are stored, absent or unknown.

A line, once appended, is never modified or removed [ARTIFACT_CONTRACT.md:222]. **The store does not enforce that:** every append rewrites the whole day file. "Append-only" is what each writer does, and the store keeps every version it has held (G16, §9.5). What a writer may replace is the archive's access control, outside this text.

### 5.5 `summary` is free text and never authoritative

`summary` is the producer's own description of the run, an open object [bdb07eb7.schema]. Nothing checks it against the record. The seal covers the record; the line is the commitment, and its `summary` is not evidence of anything.

- A checker MUST NOT read `summary` as evidence. The reference checker and the projection never read it.
- A reader that shows `summary` values MUST present them as the producer's own, unchecked words.
- The lab's own tools read `summary` for listings, counts and the daily spending cap. What they report is what producers said, not checked facts.

Vector p02 shows a `summary` that says `"verdict": "pass"` and changes nothing. Vector n35 shows that `summary`, when present, MUST be an object.

### 5.6 Which is authoritative

The record is authoritative, and the index line is the commitment to it. When a record and its line disagree on an identity field, the bundle fails (§6.4, check 4).

**The line as written when the archive admitted the record** is what the timestamp of §7 covers and what a checker reads. A line rebuilt later from a stored record can carry the right seal, but it is a new statement, made the day it is rebuilt. It is not the record's admission, and the timestamp covers it only where it is, byte for byte, the line written then. A stored record with no line is reported, never given one silently, until a save of it is made again and files its one line (§5.4) (stop 5a, unit 4, 18 Nov) [ARTIFACT_CONTRACT.md:242-247; contract-sentences.test.js:132-151].

---

## 6. The bundle

### 6.1 What a bundle is

A bundle is one folder that carries:
- one record and the index line that seals it;
- the record's kind's schemas for its version;
- the material the record's profile needs;
- in format 0.3, the targets of the record's links that it can carry;
- the custody facts of the export;
- a checksum list, and a procedure in plain words.

It is derived: it can be made again at any time, it is not a record, and it has no index line of its own.

**`bundle.json` is a view, never a source.** The checker recomputes it from the carried files and compares the two (check 6).

**Three formats.** A format number means one shape to every checker (the design session's answer 3, 14 Nov):
- **0.1** is the first format of 11 Oct, frozen;
- **0.2** is the format of every record without links: every debate record;
- **0.3** is 0.2 plus the record's own links, derived into `bundle.json`'s `relations`, with their targets carried under `linked/` (stop 4).

The generator writes 0.3 exactly when the record carries links (§2.5), and 0.2 otherwise [bundle.js:111-116, 135]. A checker that does not know a format refuses it plainly (check 1).

### 6.2 Layout

| Path | Content | Written as |
|---|---|---|
| `bundle.json` | the derived object (§6.3) | `JSON.stringify(v, null, 2)` and LF [bundle.js:31, 149-166] |
| `record/<filename>` | the record's exact bytes; the filename is the last part of its key | as stored [bundle.js:167] |
| `index/<YYYY-MM-DD>.line.jsonl` | the one index line, verbatim, ending in LF; the date is the line's `timestamp`'s | verbatim [bundle.js:168-172] |
| `instrument/snapshot.json` | the debate profile's material, when there is one (Annex A) | as committed [bundle.js:173] |
| `linked/<64 hex>` | format 0.3 only: each link target carried, its exact bytes, named by the lowercase hex of its SHA-256 with no prefix | as given [bundle.js:174] |
| `schemas/envelope.schema.json`, `schemas/index-line.schema.json` | the exact published bytes of the pair the record's own `schemaVersion` names in its kind's list (§6.5) | as published [bundle.js:175-180] |
| `provenance/custody.json` | the custody facts of the export; `locator` is null in any bundle committed to a repository | `JSON.stringify(v, null, 2)` and LF [bundle.js:109, 181] |
| `VERIFY.md` | the hand procedure (§6.8) | text [bundle.js:182, 202-271] |
| `checksums.sha256` | the SHA-256 of every other file | below [hash.js:19-34; bundle.js:183] |

Other files MAY be present if the checksum list names them; no check reads them. The folder is named `aeiiea-bundle-<sessionId>` [bundle.js:185], and a checker does not read the name.

**How a checker reads the folder** [verify.js:94-106, 649-677]:
- Before reading anything, it refuses a URL (any `scheme://`), a path that does not exist, and a path that is not a folder. A refusal is the verdict `refused`, with no checks and its own history entry (§6.7).
- It reads every regular file under the folder, by its path relative to the folder with `/` as the separator. It descends into folders and ignores everything else, such as symbolic links.
- A file whose name is not valid UTF-8 is a file the checksum list cannot name, so check 1 fails, `checksums_mismatch` (22 Nov; s97, built in checker 0.7.0, the builder's `b306ce14`, not live). The list itself is read strictly (below), so no line of it can name such a file.
- The record file is any path matching `^record/[^/]+$`. The index line is any path matching `^index/[^/]+\.line\.jsonl$`. A link target is any path beginning `linked/`.

**`checksums.sha256`** is read strictly, as the writer writes it (G26; stop 1, 29 Oct) [hash.js:36-54]:
- its bytes MUST be valid UTF-8, read as strictly as §2.1 reads JSON: bytes that are not are `checksums_unreadable` (G32; the owner, 18 Nov; built in stop 5b as checker 0.7.0, not live; s58). Until 0.7.0 goes live, the live reference decodes them with U+FFFD in place of each invalid sequence [verify.js:138];
- it MUST NOT be empty, and MUST end with LF;
- with that final LF removed, it is split on LF. **Every** piece MUST match `^([0-9a-f]{64}) [ *](.+)$`: 64 lowercase hex digits, a space, a space or `*`, then the path. Here `.` is ECMAScript's: any character except LF, CR, U+2028 and U+2029. So an empty line, a line ending in CR (CRLF line ends) and upper-case hex each make the list malformed;
- each path MUST be greater than the one before it, **in UTF-16 code-unit order**: compare the two paths as sequences of UTF-16 code units. A path equal to the one before is "named twice", and a smaller one is "not sorted". This order differs from code-point order only for characters outside the basic plane: U+10000 sorts before U+FFFF. In Python, compare `p.encode('utf-16-be')`. This order is the rule (the owner, 18 Nov), and s78 holds it.

Anything else is `checksums_unreadable` (s05 to s07; n05). `sha256sum -c checksums.sha256` runs on it as it is.

**`provenance/custody.json`** is a free object of facts about the export, read strictly (§2.1). A checker reads three things from it:
- `keyPrefix`, a string, used by check 5; anything else counts as `""` [verify.js:198-199];
- `repository`, a string, copied into the projection; anything else counts as null [kernel.js:156, 234];
- `index.path`, which is reported and never checked (decided 30 Oct, `NOTE.md` stop 1 step 3) [verify.js:520-523].

Everything else in it is reported and never checked. An unreadable custody file gives `keyPrefix` `""` and `repository` null (n71).

### 6.3 `bundle.json`: the derived object

**Not derived, and left out of the comparison** [verify.js:220-230]:
- `generatedAt`, held to the date-time rule of check 6;
- `generatedBy`, which may hold only `tool`, `toolVersion` and `codeCommit`;
- `verification.verifier`;
- **in format 0.3 only,** `notCarried`, the bundle maker's statement of why a target is not carried, which check 8 reads as a statement and never checks. In 0.1 and 0.2 the member is not the format's, so it stays in, and differs from the derivation.

**Everything else is derived** from the carried files by the frozen projection of the declared `bundleVersion` [kernel.js:10-17, 253-269].

| Member | 0.2 [kernel.js:186-251] | 0.3 [kernel.js:257-261], where it differs | 0.1 [kernel.js:99-171], where it differs |
|---|---|---|---|
| `bundleVersion` | `"0.2"` | `"0.3"` | `"0.1"` |
| `record.id` | `R.sessionId`, or null if absent | | |
| `record.artifactType`, `.schemaVersion`, `.source`, `.origin`, `.intent`, `.createdBy` | `R`'s value, or null if absent | | |
| `record.runType`, `record.key` | `L`'s value, or null if absent | | |
| `record.file` | `"record/"` and the carried record file's name | | |
| `record.bytes` | the record file's length in bytes | | |
| `commitment` | `{ algorithm: "sha256", value: L.sha256 (or null), over: "the exact bytes of record.file", carriedIn: "index/" + the first ten characters of L.timestamp + ".line.jsonl" }` | | |
| `assurance.contentCommitment` | `L.sha256` is a string matching `^sha256:[0-9a-f]{64}$` | | |
| `assurance.publisherSignature`, `.trustedTimestamp`, `.externalWitness`, `.custodyIntegrity` | `false` | | |
| `assurance.<capability>`, for each of `P`'s capabilities | `P`'s rule (Annex A.1); absent when `P` is null | | the frozen rule (Annex A.7) |
| `provenance.producer` | `{ source: R.source, createdBy: R.createdBy }` (each null if absent) | | |
| `provenance.code` | `{ repository: C.repository if a string, else null; commit: P ? P.locateCommit(R) : null; carried: false }` | | |
| `provenance.instrument` | when `P` resolves material: `{ resolution: res.state, snapshot: res.expected, file: S ? "instrument/snapshot.json" : null, note: S.note if a string, else null }`; else null | | for `symposium_session`: `{ file: "instrument/snapshot.json", note }`; else null |
| `provenance.custody` | `{ file: "provenance/custody.json" }` | | |
| `relations` | `[]` | the record's links as a list: `R.relations` when it is a list, in its order; `[]` where the record has none (22 Nov). A `relations` that is not a list, `null` included, also derives `[]`, and check 8 fails it | `[]` |
| `disclosure` | `R.accessPolicy` if a string, else `"public"` | | |
| `verification.procedure` | `"VERIFY.md"` | | |
| `verification.profile`, `.profileVersion` | the name and version of `P`, or null | | the frozen 0.1.0's for `symposium_session`; else null |
| `verification.verdict`, `.codes` | the expected verdict, below | | not present |

**The expected verdict (0.2 and 0.3)** [kernel.js:173-184, 202-207]:
- no profile, and the kind is checked by the core alone by design: `"pass"`, `[]`;
- no profile otherwise: `"partial"`, `["profile_missing"]`;
- a profile that resolves no material: `"pass"`, `[]`;
- otherwise: the verdict (§6.7) over the source result and the material result of `res` (Annex A.3), and the distinct codes other than `ok`, the source's first.

**Values are carried as they are.** A member derived from `R` or `L` takes the value found, whatever its type: a `sessionId` that is the number 42 becomes `record.id: 42` (n62). Only an absent value becomes null.

**Bundle 0.1 with no snapshot carried:** `provenance.instrument` stays `{ file: "instrument/snapshot.json", note: null }`, and `assurance.instrumentMatch` is `false` (n61) [kernel.js:99-107, 127-129, 160; frozen-0.1.0.js:17-26].

**Comparison** [compare.js:11-49]. Two objects are equal when they have the same own member names and equal values, whatever the member order. Lists are equal element by element. Strings and numbers are equal by value. The first difference is found by walking member names in sorted order; only its code matters to a vector.

### 6.4 The checks

Each check ends with exactly one status (`pass`, `fail`, `not_checked` or `unresolved`) and one code from §6.7 [result.js:2-14, 99-110]. When a check finds several problems, it reports the first in the order given below, with that problem's code. A check that cannot run to its end because of a defect in the checker is `fail`, `check_threw`, never a pass [verify.js:579-588].

**Inputs, prepared before the first check** [verify.js:665-698]:
- `B`: `bundle.json`, read strictly (§2.1), or unreadable with its reason.
- The record file: the one file under `record/` when there is exactly one. `R` is it read strictly; with none or several, `R` is unreadable.
- The line: from the one file under `index/` when there is exactly one, read this way [kernel.js:56-67]:
  - decode it as UTF-8, strictly;
  - remove one final LF if present;
  - refuse it if nothing but whitespace is left, or if another LF remains;
  - read it strictly as a JSON object.
- `C`: `provenance/custody.json`, read strictly.
- `K`: the kind registered for `R.artifactType`, when `R` is readable [kinds.js:142-146].
- `P`: the profile selected for `R.artifactType` when `R` is readable, from the registry's own entries only [registry.js:41-50]. A core-only checker selects it and keeps it aside, unrun.
- **By design:** `R` is readable, no profile is selected, and `K`'s profile is `none` [verify.js:686-689].
- **Profile missing:** `R` is readable, no profile is selected, and not by design [verify.js:690-692].
- What `P` prepares: for debates, the snapshot `S`, read strictly, and the resolution `res` (Annex A.3) [profile.js:405-412].

**Check 1, `bundle-integrity`** [verify.js:120-151]. With no files at all: `fail`, `folder_empty`. Otherwise these are the problems, in order:
1. Each file `P` requires that is absent: `profile_material_absent`. The debate profile 0.2.0 requires none [profile.js:338].
2. `B` absent or unreadable: `bundle_json_unreadable` (s08, s09). Or, if `B` is readable but its `bundleVersion` is not exactly the string `"0.1"`, `"0.2"` or `"0.3"`: `bundle_version_unknown`.
3. `checksums.sha256` absent, or malformed (§6.2): `checksums_unreadable`. Then, for each entry in the list's order:
   - the entry names `checksums.sha256` itself: `checksums_unreadable` (n04);
   - it names a file that is absent: `checksums_mismatch`;
   - the file's SHA-256 differs from the entry: `checksums_mismatch`.
4. Each carried file other than `checksums.sha256` that the list does not name: `checksums_mismatch`.

A malformed list names nothing, so step 4 lists every file; the first code stays `checksums_unreadable`. Vectors n01 to n07, s05 to s09.

**Check 2, `record-bytes`** [verify.js:153-160]:
- no record file: `fail`, `record_file_missing`;
- more than one: `fail`, `record_file_ambiguous`;
- `B` is readable and its `record.bytes` (own members) is not the record file's length: `fail`, `record_size_mismatch`. An absent `record.bytes`, or a `record` that is not an object, is not the length.

Vectors n08 to n10, n49, n65.

**Check 3, `commitment`** [verify.js:162-177]:
1. not exactly one record file: `not_checked`, `inputs_unavailable`;
2. no index file: `fail`, `index_line_missing`;
3. more than one index file: `fail`, `index_line_ambiguous`;
4. the line is unreadable (above): `fail`, `index_line_unparseable` (s11, s12);
5. **the line is misfiled** (G7; stop 1, step 3): when `L.timestamp` names a real day (§5.1), the index file MUST be `index/<its first ten characters>.line.jsonl`, or `fail`, `index_line_misfiled` (s17). When it names no real day, this step is skipped; check 6 fails it;
6. `"sha256:"` followed by the lowercase hex SHA-256 of the record's bytes is not exactly `L.sha256` (a non-string is never equal): `fail`, `commitment_mismatch`.

Vectors n11 to n17, s11, s12, s17.

**Check 4, `identity`** [verify.js:179-192]. If `R` or `L` is unreadable: `not_checked`, `inputs_unavailable`. Otherwise, for each field in the order `artifactType`, `schemaVersion`, `sessionId`, `source`, `origin`, `intent`, `createdBy`, any of these is a problem:
- the field is absent from `R`;
- it is not a string, or it is empty;
- `L`'s value is not identical to it.

Any problem: `fail`, `identity_mismatch`. Vectors n18 to n20, n62.

**Check 5, `key`** [verify.js:194-218; kernel.js:87-97]. If `R` or `L` is unreadable, or there is not exactly one record file: `not_checked`, `inputs_unavailable`. Otherwise:
1. `prefix` is `C.keyPrefix` if that is a string, else `""`.
2. **Each part MUST be a string:** `R.artifactType`, `R.schemaVersion`, `L.runType`. Any other part is `fail`, `key_mismatch`, "cannot be reconstructed" (G29; s01).
3. `L.key` MUST equal `prefix + R.artifactType + "/" + R.schemaVersion + "/" + L.runType + "/" + <the carried record file's name>`, character for character; else `fail`, `key_mismatch`.
4. **By the record's own rule** (§4.2; stop 5a, unit 3, 18 Nov). If neither rule applies, or the session rule does: `pass`. If the sealed rule does:
   - the record's sealed time (the row's `sealedAt` field) MUST be a real instant in exact form;
   - its slug MUST be text or nothing;
   - and the carried filename MUST equal `<prefix>-<slug>-<the first 16 hex of the SHA-256 of the record's bytes>-<sealed time without : and .>.json`.

   Any of these failing: `fail`, `key_mismatch` (s51). Here the seal is computed from the bytes, never read from the line.

The run type is not itself checked here; check 7 holds it to the kind's run types. Vectors n21 to n23, n50, p01, s01, s47, s51.

**Check 6, `projection-consistency`** [verify.js:248-334]:
1. `B` unreadable, not exactly one record file, or `L` unreadable: `not_checked`, `inputs_unavailable`. A record file that exists counts even when it is not JSON: its bytes are what the derivation reads.
2. **The generator's metadata.** Any of these is `fail`, `generator_metadata_invalid`:
   - `generatedAt` is not a date-time in the ECMAScript date-time string format with a time and an offset, `^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{3})?)?(?:Z|[+-](\d{2}):(\d{2}))$`, naming a real day and time (seconds 00 when absent), with an offset of at most 23 hours and 59 minutes (G11; s02) [datetime.js:16-25];
   - `generatedBy` is absent or not an object (a list is not an object);
   - `generatedBy` has a member other than `tool`, `toolVersion` and `codeCommit`.
3. `bundleVersion` unknown: `not_checked`, `inputs_unavailable`; check 1 names it.
4. **Derive** the object of §6.3. If the derivation cannot be made, the check is `fail`, `kernel_underivable`. That happens when:
   - the record is unreadable (§2.1): n51, n52, s10, s14, s15, s16;
   - `L.timestamp` does not name a real day (§5.1: the whole of it in the line schema's form, a real day and time): n53, s03.
5. **Members resting on a resolution this checker cannot make** (G27 removed at this version: the owner, 18 Nov; built in stop 5b; Annex A.3a). This step applies when all of these hold:
   - `P` resolves material (Annex A.3);
   - the format is 0.2 or 0.3;
   - `res.state` is `not-covered`: this checker's map does not cover the record's commit;
   - `B.provenance.instrument.resolution` is not `"not-covered"`: `bundle.json` states a resolution this checker cannot make.

   Then the comparison of step 6 leaves out, on both sides, the members `P` derives from the resolution, and only those:
   - `P`'s capability flags in `assurance` (for debates, `assurance.instrumentMatch`);
   - `provenance.instrument`;
   - `verification.verdict`;
   - `verification.codes`.

   Nothing in them is read, not even its form, and nothing in `bundle.json` is taken as true. The check's one result is then `fail`, `projection_mismatch`, when a compared member differs and no held derivation reproduces the compared members (below); otherwise `not_checked`, `resolution_not_covered`. Step 9 does not apply.

   **Step 7 does apply, over the members this step compares** (the builder's question, answered yes by the design session on 22 Nov, design branch `18d32937`). Where a compared member differs, each derivation `P` was released with and the checker holds frozen is tried, as step 7 says, and compared with `B` over the same members. If one reproduces them exactly, the result is still `not_checked`, `resolution_not_covered`, since the four members are not recomputed. The result's history then says, for each compared member that derivation and today's derive differently, what step 7 says. Otherwise, under a later profile, a right older bundle checked without the commit list would fail on its profile label alone. No record or vector is in that state while the profile is 0.2.0; the builder's frozen-derivations test shows the case with a scratch profile 0.3.0.

   The `source` check is already `unresolved` there, so no verdict moves for any record in the archive or any existing vector; the one case where a verdict does move is below. The members are named, not taken to be the core-only set (§6.5), so that the commit and the profile's name and version are still compared. A core-only checker leaves out its own, larger set and says `core_only` (step 9).

   **Built in stop 5b** as checker 0.7.0 (`fff1d369` on the builder's branch, not live; vectors s52 to s57). **Until 0.7.0 goes live,** the live reference (`5d98fad8`, 0.6.0) does two things, by format (the design session, 19 Nov, against the code):
   - **Format 0.2:** it takes `bundle.json`'s claim instead and passes this step, as Annex A.3a records. Under 0.7.0 four results checked without a map change: the `expectedWithoutMap` of p11, p13, p14 and p15. Check 6's `pass` becomes `not_checked`, `resolution_not_covered`, and each verdict stays `unresolved`. Their new vectors, s52 to s55, supersede them (§8.2). p10 is format 0.1, and p12's `bundle.json` states `commit-unknown`, so this step applies to neither.
   - **Format 0.3:** it takes no claim and compares every member, so a lab-made 0.3 debate bundle checked without the commit list fails check 6, `projection_mismatch`: a right bundle reported wrong. Here the rule moves a result: check 6 from `fail` to `not_checked`, and the verdict from `fail` to `unresolved` (s57, which is s49 checked without the commit list). No record in the archive is in that state, since no debate carries links and every debate bundle in the archive is 0.2. No vector made before stop 5b is checked that way either: until s52 to s57, only `conformance-v0.1` listed results without the commit list.
6. **Compare** `B`, without the members that are not derived, with the derived object. A core-only checker leaves out, on both sides, the members only a profile derives (§6.5).
7. **Held derivations** (F-28 step 1b; stop 3, 12 Nov) [verify.js:297-319]. Apply this step only when step 6 found a difference, the checker is not core-only and `P` is selected. The derivations tried are those for the bundle's own format. **Today the step applies to format 0.2 alone,** as the code tries it: the debate profile 0.2.0 derives formats 0.2 and 0.3, and only its 0.2 derivation is held frozen, so format 0.3 has no frozen derivation (G35; 22 Nov). **For the profile's next version,** in the builder's words (22 Nov): "a profile's release freezes its derivation for every format it derives, and step 7 applies to the bundle's own format wherever a frozen derivation for it is held." In step 5's case it compares only the members step 5 compares, and its result there is step 5's (22 Nov).
   - Try each derivation `P` was released with and the checker holds frozen (Annex A.7), in the profile's order. Use only those for this format and `P`'s type, whose version is not `P`'s own.
   - If one reproduces `B` exactly, the check is `pass`. The result's history then says, for each member that derivation and today's derive differently: the member, the value of the derivation `bundle.json` equals (key `reproduces`), and today's value.
   - The verdict is still today's checks'. A difference is never excused because `bundle.json` names a version.
   - While the running profile is 0.2.0, no bundle takes this path: 0.2.0's own frozen copy has the running version, and 0.1.0's is for format 0.1.
8. Any difference left: `fail`, `projection_mismatch`.
9. With no difference: a core-only checker whose profile was kept aside says `not_checked`, `core_only`. Otherwise `pass`.

Vectors n24 to n29, n36 to n40, n49, n51 to n53, n61, n62, s02, s03, s10, s13 to s16, s77, s86; step 5's are s52 to s57.

**Check 7, `schema`** [verify.js:369-405; store.js:70-77]. If `R` or `L` is unreadable: `not_checked`, `inputs_unavailable`. Otherwise:
1. **The schemas that apply** (F-28 step 1c; stop 3, 11 Nov):
   - with no kind registered for `R.artifactType`, the core pair, `bcef5b90…` and `bdb07eb7…`;
   - otherwise, the pair `R.schemaVersion` names in `K`'s list, read as an own member;
   - a version the list does not hold: `fail`, `schema_version_unlisted`, and nothing more is read (s18). The version chooses only the shape; the checks come from the profile alone.
2. For the envelope schema and then the index-line schema:
   - the carried copy is absent: `schema_copy_differs`;
   - its bytes are not the published bytes: `schema_copy_differs`. A copy that is another published schema is named as such, and fails the same way: a bundle never chooses the schema it is held to.
3. Validate `R` against the envelope schema, then `L` against the index-line schema (§6.5). Each error is `schema_rejected`.

The first problem's code is reported. Vectors n30 to n35, s18, s48, and also n14, n19, n20, n50, s01.

**Check 8, `references`** [verify.js:407-540]. This is the normative algorithm for a record's references and links, with the points the outside read of stop 4 asked to have written (F2): a link's identity, the links' order, one statement per target, a target not carried with no reason, which failure wins, the version number's form, and that a target's bytes checked are not the target checked as a record.

If `B` is unreadable: `not_checked`, `inputs_unavailable`. Otherwise run these steps in order. The first failure found is the check's result:

1. **The commit `bundle.json` names.** `B.provenance.code.commit` (own members) MUST be null or 40 lowercase hex: absent, or anything else, is `fail`, `commit_malformed` (n36).
2. **The record's commit,** with `P` selected and `R` readable:
   - `P`'s commit rule (Annex A.2): `fail`, `commit_malformed` (n48, n56);
   - `P.locateCommit(R)` MUST equal that commit: else `fail`, `commit_mismatch`.
3. **The links' shape.** Let `links` be `R.relations` when `R` is readable and carries links (§2.5), else an empty list.
   - `links` that is not a list: `fail`, `relations_malformed`.
   - Then, for each link in the record's order:
     - not an object with exactly the own members `type` and `target`: `relations_malformed`;
     - `type` not `derivedFrom` or `partOf`: `relations_malformed`;
     - `target` not an object with exactly the one own member `sha256`, a string matching `^sha256:[0-9a-f]{64}$`: `relations_malformed`;
     - the pair (`type`, `target.sha256`) already seen in this record: `relations_malformed`.
4. **The contract.** At least one link, and `R`'s `contractVersion` not at or after 0.3.0 (§1.4): `fail`, `relations_need_newer_contract`. This runs before anything else of the bundle is read.
5. **The format.** If `B.bundleVersion` is not `"0.3"`:
   - at least one link: `fail`, `relations_need_newer_format`;
   - any carried file under `linked/`: `fail`, `linked_unnamed`;
   - otherwise there are no links to check: go to step 10.
6. **Format 0.3 holds a record with links.** If `R` carries no links (no `relations` member, an empty list, or `R` unreadable): `fail`, `relations_absent` (s19). A record without links is bundled in 0.2.
7. **The carried targets.** For each carried file under `linked/`:
   - its path MUST be `linked/` followed by 64 lowercase hex and nothing else, so no deeper folder: else `fail`, `linked_unnamed`;
   - its hex MUST be the target of some link: else `fail`, `linked_unnamed` (s38, s43).
8. **The statement of what is not carried.** `B.notCarried` MAY be absent. When present (all of the following are `fail`, `not_carried_malformed`):
   - it MUST be a list;
   - each entry, in order, MUST be an object with exactly the own members `target` and `reason`;
   - `target` MUST be an object with exactly the one own member `sha256`, a string;
   - `reason` MUST be `not_servable` or `too_large`;
   - `target.sha256` MUST match `^sha256:[0-9a-f]{64}$` and name a link's target;
   - that target MUST NOT be carried;
   - it MUST NOT be stated already: **one statement per target**, even where two links of different types name it (s46).

   These tests run in the order listed. Every target not carried MAY be left without a statement: its link is then "not checked, with no reason stated" (s41).
9. **Each link, in the record's order.**
   - If its target is carried, the SHA-256 of the carried bytes MUST be the target's hex: else `fail`, `relation_target_mismatch` (s37, s42). This holds even when an earlier link's target was not carried.
   - If its target is not carried, the link is **not checked**, and the statement of step 8, if any, is shown as the bundle maker's, never checked.
   - Two links naming one target are each checked, or each not checked.
10. **Then, with no failure:**
    - the record declares a contract version this checker does not know: `not_checked`, `contract_unknown` (s44, s45);
    - otherwise, any link not checked: `not_checked`, `link_not_carried` (s36, s41, s46);
    - otherwise, a core-only checker whose profile was kept aside, with `R` readable: `not_checked`, `core_only`;
    - otherwise: `pass`.

**Which result wins:** any failure, in the order of steps 1 to 9; then `contract_unknown`; then `link_not_carried`; then `core_only`; then `pass`. The result lists each link (its type, its target, whether it was checked, and the statement shown) in `detail.links` [verify.js:478-495, 518].

**What check 8 does not do.** It never reads a target as a record: no seal, line, schema, kind or link of a target is checked, and no other bundle is opened. A target is checked only as bytes that hash to its name (§2.5). Nor does it check the custody file's `index.path` (§6.2).

**Check 9, `claims`** [verify.js:542-565]. If `B` is unreadable: `not_checked`, `inputs_unavailable`. If `B.assurance` is absent or not an object (a list is not an object): `fail`, `assurance_flags_absent` (n40, s13). Otherwise these are the problems, in order:
1. Each core capability (`contentCommitment`, `publisherSignature`, `trustedTimestamp`, `externalWitness`, `custodyIntegrity`) that is not a member: `assurance_flags_malformed`.
2. Then each member, in **ECMAScript's own-key order**: first every name that is an array index (the canonical decimal form of an integer from 0 to 2³² − 2, such as `"2"` but not `"02"`), in increasing numeric order; then every other name, in the file's order. A language whose maps keep only insertion order must sort this way itself. This order is the rule (G33; the owner, 18 Nov), and s77 holds it. For one member, the tests below are tried in order, and the first that applies is that member's only problem:
   - a value that is not a boolean: `assurance_flags_malformed` (n39, n54);
   - `contentCommitment` true while check 3 did not pass: `claim_unsupported`;
   - any other core capability true: `claim_unsupported`, since no material for any of them is carried in this version;
   - a member that is neither a core capability nor a capability of the selected profile (for a core-only checker, of the profile kept aside): `claim_unsupported`, **whatever its value** (n38).

The check reports the first problem in this whole order (n55). Vectors n37 to n40, n54, n55, s13, and also n08, n11.

**The `profile` check.** After the nine:
- **Profile missing:** one more check, `profile`, `not_checked`, `profile_missing`. A record of a type with no profile here is never an unqualified pass (n30) [verify.js:701-703].
- **By design:** `profile`, `pass`, `core_by_design`: the nine are every check its records are held to (s32 to s45) [verify.js:704].
- **A core-only checker** with a profile kept aside: each of that profile's checks, by its id and in its order, `not_checked`, `core_only` [verify.js:705].
- **Then the selected profile's own checks,** in its order [verify.js:706-711]. For `symposium_session` these are `source`, `instrument`, `run` and `invariants` (Annex A).

A record that is unreadable gets no `profile` check and no profile.

**Values of the wrong shape** (G30; stop 1, 29 Oct). Each file the contract means as an object is refused when it is not one, with that file's own code, never `check_threw`. These vectors supersede draft 0.2's n63, n64 and n67 to n70; n65 and n71 stand:

| Vector | The value | Checks that do not pass |
|---|---|---|
| s08 (n63) | `bundle.json` is `[]` | bundle-integrity `bundle_json_unreadable`; projection-consistency, references, claims not_checked `inputs_unavailable` |
| s09 (n64) | `bundle.json` is `null` | as s08 |
| s10 (n67) | the record is `[]` | identity, key, schema not_checked; projection-consistency `kernel_underivable`; claims `claim_unsupported`; no `profile` check |
| s14 | the record is a number | as s10 |
| s11 (n68) | the line is `[]` | commitment `index_line_unparseable`; identity, key, projection-consistency, schema not_checked; claims `claim_unsupported` |
| s12 (n69) | the line is `null` | as s11 |
| s13 (n70) | `assurance` is `[]` | projection-consistency `projection_mismatch`; claims `assurance_flags_absent` |

`vectors.json` gives each one's full list of checks; this table names only the ones that do not pass.

### 6.5 Profiles, schemas, and the core alone

**A profile** is what one kind adds to the core [profile.js:331-496; registry.js:1-39]:
- its name and version, apart from the record's `schemaVersion`;
- the kind it applies to;
- the files it requires, and the material a bundle of the kind may carry;
- the assurance capabilities it can establish;
- where it finds the producing code's commit inside the record, and its rule for that commit;
- how it resolves and prepares its material;
- its own checks;
- the words for what its checks establish;
- the derivations it was released with, held frozen.

Since stop 3 the schemas are not the profile's: they are the kind's, by the record's own version (§2.3).

**Selection.** The profile is selected from `R.artifactType`, which is inside the sealed bytes, and only from the checker's own registry. That registry holds a kind's profile only where the checker implements exactly that profile, at exactly the version the kind's row names, for that kind [registry.js:12-39]. `bundle.json`'s `verification.profile` and `profileVersion` are declarations that check 6 compares, never inputs: a bundle cannot choose a weaker or different profile (n26).

**Schemas by the record's own version.** The checker holds its own copy of every published schema, named by the SHA-256 of its exact bytes, and checks that each copy hashes to its name before use [store.js:62-68]. The carried copies MUST be those bytes (check 7). A carried schema never selects anything. A published schema is never edited or removed; a new version publishes its own beside the old [store.js:1-18, 27-42].

| Fingerprint | Role | Title | Published |
|---|---|---|---|
| `sha256:bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b` | envelope | AEIIEA record envelope, v0.1 (debates at 1.3.0; the core pair) | 2026-10-11 |
| `sha256:bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41` | index line | AEIIEA index line, v0.1 (debates at 1.3.0 and 1.4.0; the core pair) | 2026-10-11 |
| `sha256:adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43` | envelope | `symposium_session` 1.4.0 | 2026-11-18 |
| `sha256:80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec` | envelope | `source_capture` 0.1.0 | 2026-11-14 |
| `sha256:e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86` | index line | `source_capture` 0.1.0 | 2026-11-14 |
| `sha256:96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2` | envelope | `reading` 0.1.0 | 2026-11-14 |
| `sha256:2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44` | index line | `reading` 0.1.0 | 2026-11-14 |
| `sha256:18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754` | envelope | `model_snapshot` 0.1.0 | 2026-11-14 |
| `sha256:bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa` | index line | `model_snapshot` 0.1.0 | 2026-11-14 |

[store.js:29-47]. Their bytes travel in the fixture bundles under `schemas/`, and in `shared/assurance/schemas/published/`.

**Evaluating them** [json-schema-subset.js:1-25, 54-118]:
- The published schemas use these keywords and no others: `$schema`, `title`, `description`, `type`, `required`, `properties`, `enum`, `const`, `pattern`, `minLength`, `items`, `minItems`, `allOf`, `if` and `then`. Any JSON Schema 2020-12 validator gives the reference's answer on them.
- The reference evaluates exactly `type`, `required`, `properties`, `additionalProperties`, `enum`, `const`, `pattern`, `minLength`, `maxLength`, `items`, `minItems` (since stop 4), `allOf` and `if`/`then`/`else`. It ignores the annotations `$schema`, `$id`, `$comment`, `title`, `description` and `examples`. It refuses any other keyword, which surfaces as `check_threw`.
- A `pattern` is an ECMAScript regular expression with the `u` flag, matched as an unanchored search.
- An integer is a number with no fractional part, so `1.0` is an integer.

**A kind checked by the core alone, by design** (the design session's answer 1, 14 Nov; stop 4). A row whose profile is `none`, in so many words, says its kind has no profile and none is missing [kinds.js:53-54, 164-169]. A record of such a kind passes when every core check passes, its links included, and its `profile` check passes with `core_by_design`. What such a pass establishes, and what it does not, the result says in its own words [verify.js:606-628]:
- **established:** the bundle's files as its list names them; the record's bytes and the line that seals them; its identity fields and its key; `bundle.json` as derived from them; its envelope and line against its kind's own schemas; its links well formed, and each target carried the very bytes its link names;
- **not established:** that every file the record's body names by its fingerprint is one the record links to, directly or through a receipt (§2.4); and that anything the record says is true, about its source or anything else.

**A core-only checker** (Q1, decided by the design session, 9 Nov; stop 2) [verify.js:232-246, 295-296, 328, 538, 552, 605, 705; aeiiea-verify.js:5-8]:
- it runs the nine core checks, with the kind's schemas from its registry row, and keeps the record's profile aside, unrun;
- check 6 compares every member except those only a profile derives: the profile's own `assurance` flags, `provenance.code.commit`, `provenance.instrument`, and `verification.profile`, `.profileVersion`, `.verdict` and `.codes`. Where the rest agree, it says `not_checked`, `core_only`;
- check 8 runs steps 1 and 3 to 10 and leaves the record's own commit, step 2, to the profile, so that with no failure and nothing else not checked it says `not_checked`, `core_only`;
- check 9 counts the kept-aside profile's capabilities as known;
- each of that profile's checks is `not_checked`, `core_only`;
- for a kind with no profile, by design or missing, it is the full checker.

Three properties follow, and the reference's tests hold them over every fixture: it never passes a record whose kind has a profile; on every check it runs, its status is the full checker's, or `not_checked` `core_only` where a profile's work was left; and where the two verdicts differ, every failing check of the full result is one it left.

### 6.6 Claims

`assurance` in `bundle.json` is the machine-readable statement of what material the bundle carries.

- **Core capabilities:** `contentCommitment`, `publisherSignature`, `trustedTimestamp`, `externalWitness`, `custodyIntegrity` [verify.js:41]. In this version only `contentCommitment` may be true.
- **Profile capabilities** are registered by the profile; for debates, `instrumentMatch` [profile.js:345]. Their values are derived in check 6 and established by the profile's own checks.
- **An unknown claim fails, whatever its value** (check 9; n38).

What is established and what is not is rendered by the checker from its own results, never copied from the bundle [verify.js:590-638]. Every result lists these standing limits:
- who published the record;
- when the record existed;
- that the record and its line were not rewritten together;
- an external witness to the record;
- and either "that the auditor was right, or that anything the record says is true", or, for a kind checked by the core alone, its own sentence and the sentence about fingerprints in the body (§6.5).

"That the auditor was right" is meant only of kinds whose profile has an auditor (the builder and the design session, 14 Nov): today only debates. The rendered words are never compared (G25).

### 6.7 The verdict, the codes and the output

**The verdict** comes from the statuses of all the checks, in this order of precedence [result.js:112-120]:
1. any `fail`: `fail`;
2. otherwise, any `unresolved`: `unresolved`;
3. otherwise, any `not_checked`: `partial`;
4. otherwise: `pass`.

`refused` is not a verdict of this rule. It is the answer to input that is not a folder [verify.js:111-116, 649-656]. The command line exits 0 for pass, 1 for fail, 2 for partial and 3 for unresolved, and 64 for a refused argument or an unreadable map; `--core-only` runs it as a core-only checker [aeiiea-verify.js:5-43].

**The codes.** Each code names the statuses it may carry [result.js:16-97]:

| Check | Code | Statuses |
|---|---|---|
| any | `ok` | pass |
| any | `check_threw` | fail |
| any | `inputs_unavailable` | not_checked |
| bundle-integrity | `folder_empty`, `profile_material_absent`, `bundle_json_unreadable`, `bundle_version_unknown`, `checksums_unreadable`, `checksums_mismatch` | fail |
| record-bytes | `record_file_missing`, `record_file_ambiguous`, `record_size_mismatch` | fail |
| commitment | `index_line_missing`, `index_line_ambiguous`, `index_line_unparseable`, `index_line_misfiled`, `commitment_mismatch` | fail |
| identity, key | `identity_mismatch`, `key_mismatch` | fail |
| projection-consistency | `generator_metadata_invalid`, `kernel_underivable`, `projection_mismatch` | fail |
| projection-consistency | `resolution_not_covered` (checker 0.7.0, stop 5b; G27's removal) | not_checked |
| schema | `schema_copy_differs`, `schema_rejected`, `schema_version_unlisted` | fail |
| references | `commit_malformed` | fail |
| references | `commit_mismatch`, `relations_malformed`, `relations_need_newer_contract`, `relations_need_newer_format`, `relations_absent`, `linked_unnamed`, `relation_target_mismatch`, `not_carried_malformed` | fail |
| references | `contract_unknown`, `link_not_carried` | not_checked |
| claims | `assurance_flags_absent`, `assurance_flags_malformed`, `claim_unsupported` | fail |
| profile | `profile_missing` | not_checked |
| profile | `core_by_design` | pass |
| projection-consistency, references, a profile's checks | `core_only` | not_checked |
| source (Annex A.3) | `commit_malformed`, `snapshot_missing_required`, `snapshot_unreadable`, `snapshot_mismatch`, `snapshot_not_expected` | fail |
| instrument, invariants (Annex A.3, the material result) | `commit_malformed`, `snapshot_missing_required`, `snapshot_unreadable`, `snapshot_mismatch`, `snapshot_not_expected` | not_checked |
| source | `historical_snapshot_not_committed` | pass |
| instrument, invariants | `historical_snapshot_not_committed` | not_checked |
| source, instrument, invariants | `producer_commit_unknown` | not_checked |
| source, instrument, invariants | `archive_coverage_unresolved` | unresolved |
| instrument, invariants (Annex A.4 step 3, A.6 step 2; no bundle reaches it, below) | `snapshot_absent` | not_checked |
| instrument (Annex A.4) | `instrument_block_absent`, `snapshot_malformed`, `instrument_mismatch` | fail |
| run (Annex A.5) | `stop_reason_absent`, `canonical_abnormal_ending`, `canonical_unsettled` | fail |
| invariants (Annex A.6) | `invariant_violated` | fail |

This table follows Annex A.3's, check by check (22 Nov). A code's statuses in `result.js` are the union of these [result.js:16-97].

**No bundle reaches `snapshot_absent`** (22 Nov, read from the code) [profile.js:53-58, 263-274; verify.js:681]. A profile's checks run only on a record that reads, and such a record's commit always resolves to a state (Annex A.3). Every state but `present` gives `instrument` and `invariants` their material result first (A.4 step 2, A.6 step 1), and `present` needs a carried snapshot that reads as an object. So the code is listed and no case can expect it. Each of the other seven codes no case expected before 22 Nov now has a vector, s98 to s104 (§8.5).

**The output** of the reference is one JSON object with these members [verify.js:642-741]:
- `verifier` (name and version), `bundle` (the folder's name), `verdict`;
- `profile`, the profile run, or null;
- `declared`, what `bundle.json` declares of its format and profile;
- `history`, below;
- `profileMissing`;
- `map`, which commit-to-snapshot map the profile resolved with (Annex A.3);
- `contract`: `{ declared, status, text }`, from `R`'s `contractVersion` (null when `R` is unreadable). `status` is `known`, `unknown` or `undeclared`. `declared` is the value when it is a string, else null [verify.js:72-84];
- `checks`: `[{ id, status, code, reason, detail? }]`; check 8's `detail.links` lists each link;
- `established`, `notEstablished`, and `notEstablishedKinds`, each line's kind (`failed`, `not-checked` or `limit`);
- `assurance: { declared, evaluated }`;
- `custody`;
- for a core-only checker, `coreOnly: true` and `profileNotRun`.

**The record's history** (F-28 step 1a; stop 3, 11 Nov) [verify.js:336-358]. Beside the verdict, never changing it:
- `stated`: what `bundle.json` says the record was made under: `{ by: "bundle.json", checked: false, bundleVersion, profile, profileVersion }`, or null when `B` is unreadable;
- `ran`: the profile the checks ran under, `{ name, version }`, or null;
- `made`: `"not_established"`;
- `sentence`: "When the record was made, and which rules it was entitled to, are not established.";
- `differences`: from check 6's held derivations, each `{ member, reproduces: { profile, version, value }, today: { profile, version, value }, sentence }`, worded "bundle.json equals the derivation of …", never "made under";
- `claims`: empty from contract 0.3.0, since check 6 no longer compares under a claim of `bundle.json`'s (G27 removed). It is kept so the entry's shape does not change. Until checker 0.7.0 goes live, the live reference still names G27's claim here, `established: false`.

A refused input has its own entry: nothing stated, nothing ran, and the sentence that no rules were reached (stop 4, unit 1) [verify.js:111-116].

A conforming checker MAY print another shape. The vectors compare only the verdict and the checks.

### 6.8 By hand, with no checker

`VERIFY.md` in every bundle gives the hand checks [bundle.js:202-271]:
- `sha256sum -c checksums.sha256`;
- the record's SHA-256 compared with the line's `sha256`;
- the seven identity fields compared by eye;
- in format 0.3, each file under `linked/` hashed and compared with its own name: `for f in linked/*; do echo "$(sha256sum "$f" | cut -c1-64)  $f"; done`, and the record's `relations` read for the names.

They reproduce the evidence behind checks 1, 3 and 4 and part of check 8, but not those checks in full. They run nothing of checks 2, 5, 6, 7 and 9 or of the profile.

### 6.9 What changed since `PORTABLE_BUNDLE_V0_1.md` (draft 3)

That document specified checker and profile 0.1.0 and format 0.1. The differences are listed in G12. Since draft 0.2 of this spec, each change is the decision of a known gap, listed at the end with its stop and date.

### 6.10 Standards: compatible, not built on

A record must stay understandable if every outside standard disappears; the lab writes into a standard when someone needs it, and its record stays the source (`assurance/ASSURANCE_STANDARDS_MAP.md`). Since stop 4 that document maps the links and the new kinds onto W3C PROV on paper, before the kinds go live (the design session, 14 Nov):
- `derivedFrom` is `prov:wasDerivedFrom`, the target the entity whose bytes hash to the fingerprint;
- `partOf` is Dublin Core's `dcterms:isPartOf` (PROV has none);
- a receipt describes a fetch, a `prov:Activity` that generated each original it kept;
- a reading is a `prov:Entity` derived from (or quoted from) the original, reached by following its receipt's link;
- a target not carried, with its stated reason, is never projected as a fact.

No export to PROV is built, and nothing in this contract depends on one.

**BagIt** (RFC 8493): a bundle can be carried unchanged inside a BagIt bag. It was tried on 18 Nov, by the review session and by the design session with the Library of Congress's own tool: the bags' checksums matched, and the checker gave the same result on every check inside them (the design branch's `30-answers-to-stage-notes.md`, "Stop 5a's unit 5 read"; `50-reports/bagit-test-2026-11-18.txt`).

---

## 7. The witness

### 7.1 What it covers

A witness here is an RFC 3161 timestamp from an outside authority over the SHA-256 of an **inventory** of the archive's index files [PROCEDURE.md:1-24; snapshot.js:1-9]. The inventory reaches further in three steps:
- it lists each index file at one stored version, with the digest of that version's bytes;
- each listed file holds its lines, byte for byte;
- each line's seal names one record's bytes.

So for a record whose line is in a listed file, at the listed version, an established timestamp shows this: the line, and with it the record's digest, existed by the time in the token, as the authority states time under its policy.

It does not cover:
- a record whose day file is not listed, or is listed at an earlier version;
- the completeness of the archive. An inventory is the listing as read, not an atomic view [PROCEDURE.md:28];
- who made anything, or whether anything a record says is true.

The timestamp is said of the inventory, never of a record; a record is said to be covered by it (§7.6).

The archive's inventory was timestamped by DigiCert on 14 Oct 2026, and again at each go-live of the core sitting: 2, 10, 13, 16 and 21 Nov, each over the inventory `sha256:d1d424a4…` of 85 day files, on the owner's standing word of 30 Oct for those closing timestamps [policy.json; the 21 Nov entry in the records commit `1d08a9a5`]. A daily timestamp is not built yet (G17).

### 7.2 The inventory

The inventory is UTF-8 text, one line per index file [snapshot.js:4-28, 36-108]:

```
<path> <version> sha256:<hex>LF
```

- `<path>` matches `^manifest/[a-z0-9_-]+/\d{4}-\d{2}-\d{2}\.jsonl$`: the day file's path in the archive, without the store's prefix.
- `<version>` is the store's version identity for the file: the base64url form (RFC 4648 §5, no padding) of the identity's UTF-8 bytes. It MUST be canonical, meaning it re-encodes to the same text, and it decodes to 1 to 1,024 bytes of valid UTF-8.
- `<hex>` is the 64 lowercase hex digits of the SHA-256 of that version's bytes.
- The lines are sorted strictly by path, in code-unit order. No path appears twice and no line is blank. The file ends in LF and holds at least one line.
- A file is listed only when complete, meaning empty or ending in LF [snapshot.js:18-22, 57, 72].

The inventory's commitment is the SHA-256 of its exact bytes, written `sha256:<hex>`. The file is named `<hex>.txt` [PROCEDURE.md:12].

### 7.3 The request and the response

- **The request** is a DER `TimeStampReq` built by `openssl ts -query -digest <hex> -sha256 -cert`. It carries a SHA-256 message imprint equal to the inventory's digest, a nonce, and a request for the authority's certificate [PROCEDURE.md:34-49].
- **The response** is the authority's DER `TimeStampResp`, kept as received [PROCEDURE.md:51-72].
- Each file is named by the SHA-256 of its own bytes: `req-<hex>.tsq` and `<hex>.tsr`. Neither is ever rewritten [PROCEDURE.md:13-14, 24].

### 7.4 The trust, pinned in this text

A checker's trust comes from its own copy of the policy, never from a package or a token [`HOW_WE_BUILD.md` §2 rule 12; PROCEDURE.md:102-115]. For this version, this text is that copy:

| | |
|---|---|
| Authority | DigiCert, RFC 3161 time-stamping |
| Trust anchor | DigiCert Trusted Root G4, serial `059B1B579E8E2132E23907BDA777755C`, SHA-256 fingerprint `55:2F:7B:DC:F1:A7:AF:9E:6C:E6:72:01:7F:4F:12:AB:F7:72:40:C7:8E:76:1A:C2:03:D1:D9:D2:0A:C8:99:88` |
| Approved policy identifier | `2.16.840.1.114412.7.1` (DigiCert Trusted Time-stamping) |
| Accepted algorithms | digest `sha256`; signature `sha256WithRSAEncryption`; public key `rsaEncryption` of 2,048 bits or more |
| Refused whatever a policy says | digests `sha1`, `md5`; signatures `sha1WithRSAEncryption`, `ecdsa-with-SHA1`, `md5WithRSAEncryption` |

[policy.json; receipts.js:54-70]

The policy file inside the evidence package records the lab's decisions, each a dated entry. A checker compares it with this table and decides by this table. The entries added since draft 0.2 record the closing timestamps of §7.1; none changes the trust.

### 7.5 Checking a timestamp with OpenSSL alone

A timestamp check has three outcomes [establish.js:1-17, 30-54; PROCEDURE.md:84-115]:
- **`established`** only when every step holds;
- **`not_established`** when any step fails, whatever else is missing;
- **`not_checked`** when no step failed and one cannot be completed because a tool, a file or the request is missing (22 Nov).

**A digest given in place of the request** (w04's form, `openssl ts -verify -digest <hex>`) is not a request. Step 2 cannot be completed with it, so where no step fails the outcome is `not_checked`: the token's binding to a request cannot be checked (the design session, 22 Nov; s95).

**How the steps run in that form** (22 Nov, read from checker 0.7.0, the builder's `b306ce14`, not live). The digest given takes the place of step 1's. No inventory is read, not even one given beside the digest, so the digest need not be the inventory's own: nothing compares the two. A digest that is not 64 lowercase hex is `not_established`. Step 2 is not run. Step 3 compares the token's `Message data` with the digest given, and compares no nonce. Step 5 is `openssl ts -verify -attime <seconds> -digest <hex> -in <hex>.tsr -CAfile root.pem -untrusted chain.pem`. Steps 4 and 6 to 9 are as written. **w04 fails at step 3:** its digest is w02's inventory's, which the token does not cover, so it is `not_established`. No vector gives a digest the token covers beside an inventory it is not the digest of.

**The time a check is made at.** The certificates on a token's path have end dates, so whether the path holds depends on when it is checked. A live check uses the present time. **Each vector names its own time, `attime`, and is checked as at that time,** so its expected outcome never changes with the calendar. Give OpenSSL `-attime` with that time in seconds since 1970-01-01T00:00:00Z, in steps 5 and 8. For 2026-10-22T12:00:00Z that is `1792670400`, which `date -u -d 2026-10-22T12:00:00Z +%s` prints. OpenSSL uses the time for certificates' validity only; the token's own time is read in step 3.

1. **The inventory's digest.** `openssl dgst -sha256 <inventory>.txt` gives the hex in the file's name.
2. **The request is over it.** `openssl ts -query -in req-<hex>.tsq -text` shows `Hash Algorithm: sha256`, and its `Message data` is that digest. Note the `Nonce`.
3. **The response is granted, and its token says what it should.**
   - `openssl ts -reply -in <hex>.tsr -text` shows `Status: Granted.`
   - Read the token's own fields from the signed token alone: `openssl ts -reply -in <hex>.tsr -token_out -out token.der`, then `openssl ts -reply -in token.der -token_in -text`. Under `TST info`, `Message data` MUST be the digest and `Nonce` MUST be the request's; read the `Policy OID` and the `Time stamp` there.
   - The reply's status text lies outside the signature [PROCEDURE.md:74-82].
4. **The trust file holds exactly one certificate, the pinned root, and no other PEM block.**
   - `grep -c -- '-----BEGIN' root.pem` prints 1, and that block is a `CERTIFICATE`.
   - `openssl x509 -in root.pem -noout -fingerprint -sha256` prints the fingerprint of §7.4.
   - Intermediates go in a separate file given as untrusted, never in the trust file. The tool trusts every certificate in the trust file it is given [PROCEDURE.md:91].
5. **The token checks out against the request and the anchor.** `openssl ts -verify -attime <seconds> -queryfile req-<hex>.tsq -in <hex>.tsr -CAfile root.pem -untrusted chain.pem` prints `Verification: OK` [PROCEDURE.md:92-100].
6. **The policy identifier is approved:** the `Policy OID` of step 3 is in §7.4.
7. **The signer's certificate, taken out of the token.**
   - `openssl pkcs7 -inform DER -in token.der -print_certs -out token-certs.pem` writes every certificate the token carries. Each DigiCert token here carries three.
   - `openssl cms -verify -inform DER -in token.der -noverify -signer signer.pem -out /dev/null` writes the one certificate that made the token's signature. A token whose signature does not hold names no signer.
   - `openssl x509 -in signer.pem -noout -subject -nameopt utf8,sep_comma_plus_space` prints `subject=` and then the signer's name, the result's `signer` (22 Nov). It is also the first name on step 8's path.
   - The DigiCert tokens also carry a cross-signed copy of the pinned root, issued by DigiCert Assured ID Root CA. It is reported and left out: it is not on the path [PROCEDURE.md:110].
8. **The signer's path reaches the pinned root.** The candidates for the path are the chain file and the token's own certificates, together (22 Nov): `cat token-certs.pem chain.pem > pool.pem`, then `openssl verify -attime <seconds> -purpose timestampsign -show_chain -nameopt utf8,sep_comma_plus_space -CAfile root.pem -untrusted pool.pem signer.pem`. It prints `signer.pem: OK`, then the chain from the signer through the intermediate to the pinned root [PROCEDURE.md:110], one `depth=` line for each certificate. The result's `path` is those lines' names in order, each without the ` (untrusted)` OpenSSL adds after a certificate from the pool (22 Nov). For the DigiCert tokens either source alone would suffice.
9. **The algorithms are accepted** [PROCEDURE.md:110]:
   - the imprint is `sha256` (steps 2 and 3);
   - the token's own signature: in `openssl cms -cmsout -print -inform DER -in token.der`, the signer's `digestAlgorithm` is `sha256` and its `signatureAlgorithm` is `rsaEncryption`, which together are `sha256WithRSAEncryption`;
   - each certificate on the path of step 8: in `openssl x509 -in <certificate> -noout -text`, the signer's and the intermediate's `Signature Algorithm` is `sha256WithRSAEncryption`, and every `Public-Key` on the path, the anchor's included, is RSA of at least 2,048 bits. The anchor's own signature is not on the path and is not judged.

**What these steps establish together:** the token binds this digest and this nonce, was signed by a certificate that chains to the pinned root, and carries the time shown. They do not show:
- that the inventory was complete;
- when any record was made;
- who published anything;
- that the authority's clock was right beyond the authority's own policy.

Revocation is not consulted. Paths are judged at the time the check is made at: the present time for a live check, a vector's `attime` for a vector. After 2037-11-04, when the signer's certificate ends, the 2026-10-14 tokens stop establishing (w08) [PROCEDURE.md:100, 168-190].

**Comparing results.** A witness vector is compared by its outcome, and for an established one by the fields under `expected` in `vectors.json`. OpenSSL's messages are never compared, because their words differ between versions.

**A certificate's name** is written in the vectors' form: short field names, in the certificate's own order, each `name=value` with no space around `=`, joined by `, `, and nothing quoted or escaped. So `C=US, O=DigiCert, Inc., CN=DigiCert Trusted G4 TimeStamping RSA4096 SHA256 2025 CA1`. `-nameopt utf8,sep_comma_plus_space` prints this form, as tried with OpenSSL 3.0.13 on the vectors' own certificates. `-nameopt oneline` does not: it prints `C = US, O = "DigiCert, Inc.", …`. Give the option to the two commands whose names the result compares (22 Nov): `openssl x509 -subject` for the signer (step 7) and `openssl verify -show_chain` for the path (step 8). `openssl pkcs7 -print_certs` takes no `-nameopt`: OpenSSL 3.0.13 refuses it as an unknown option (tried by the design session, and again here), as 3.0.20 does (seen by Kimi). Step 7's other commands print no name the result compares.

**The fields, and their forms** (brought here from draft 0.2 and `vectors.json` on 22 Nov, so that nothing else is needed). An established vector lists these under `expected`:

| Field | What it is, and its form |
|---|---|
| `outcome` | `established`, `not_established` or `not_checked` |
| `inventoryDigest` | the inventory's SHA-256 (step 1): `sha256:` and 64 lowercase hex |
| `requestImprint` | the request's message imprint (step 2): 64 lowercase hex, no prefix |
| `tokenImprint` | the token's message imprint, from `TST info` (step 3): 64 lowercase hex, no prefix |
| `imprintAlgorithm` | the imprint's hash: `sha256` |
| `nonce` | the token's nonce as OpenSSL prints it in `TST info`: `0x` and uppercase hex, as in `0xD4BBD8DA11A7EC7C` |
| `status` | the reply's status text: `Granted.` |
| `policyOid` | the token's policy identifier, dotted: `2.16.840.1.114412.7.1` |
| `time` | the token's time, in UTC, to the second: `YYYY-MM-DDTHH:MM:SSZ`, as in `2026-10-14T22:24:41Z`. OpenSSL prints it as `Oct 14 22:24:41 2026 GMT`. A time with a fraction of a second is written as below |
| `trustFileCertificates` | how many certificates the trust file holds (step 4): `1` |
| `rootFingerprint` | the SHA-256 of the trust file's certificate, DER: `sha256:` and 64 lowercase hex, no colons |
| `algorithms` | an object (step 9): `imprint`, the imprint's hash (`sha256`); `signerDigest`, the CMS signer's `digestAlgorithm` (`sha256`); `tokenSignature`, the token's signature as one name (`sha256WithRSAEncryption`); `path`, an object of `signatures` and `keys` (below) |
| `algorithms.path.signatures` | the signature algorithm of each certificate on the path but the anchor, the distinct names sorted and joined by `, `: `sha256WithRSAEncryption` |
| `algorithms.path.keys` | each public key on the path, the anchor's included, written `<algorithm>, <bits> bits`, the distinct ones in path order joined by `; `: `rsaEncryption, 4096 bits` |
| `signer` | the subject of the certificate that made the token's signature (step 7), as a name |
| `path` | the subjects on the path of step 8, from the signer to the anchor, as names, in that order |
| `tokenCertificates` | how many certificates the token carries (step 7): `3` |
| `listed` | (w02) the inventory line for the day file given, the one whose path the day file's path ends with: `{ path, versionId, sha256, dayFileSha256 }`. Here `versionId` is the line's version decoded from base64url, `sha256` the hex the line lists, and `dayFileSha256` the hex SHA-256 of the day file given |
| `rootFingerprintPinned` | (w05) whether the trust file's certificate has the pinned fingerprint: `false` there |
| `refusedBeforeTheTool` | (w07) a sentence stating a fact; the answer is `true` where step 4 refused the trust file, so that no verification ran: neither step 5's `openssl ts -verify` nor step 8's `openssl verify` (22 Nov). By then OpenSSL has read the request and the token (steps 2 and 3), which is reading, not verification. Only w07 lists it, a trust file of two certificates |
| `leftOut`, `note` | sentences, shown and never compared |

A vector that is not established lists `outcome` alone, or with one of the last three fields.

**Which path, a fraction of a second, and an empty chain file** (22 Nov, read from the lab's checker and its adapter for the vectors). Where more than one path to the pinned root could be built, the result names the one OpenSSL builds and prints in step 8. The vectors' tokens have one: the cross-signed copy of the root they carry leads to another root and is left out (step 7). A token's time with a fraction of a second is written to the millisecond, as ECMAScript's `Date` reads it and `toISOString` writes it: a fraction of zero milliseconds as whole seconds (`2026-10-14T22:24:41Z`), any other with three digits (`.5` as `2026-10-14T22:24:41.500Z`), digits past the third dropped. The vectors' tokens have whole seconds, so no vector tests a fraction. An empty chain file is untested: the package holds no empty file (§8.5).

**The witness vectors** are w01 to w08 in `conformance-v0.1/vectors.json`, unchanged since draft 0.2: the archive timestamp of 14 Oct (w01), a synthetic one (w02), a token against another request or digest (w03, w04), the intermediate given as the anchor (w05), a token altered (w06), a trust file holding two certificates (w07), and w01 checked after its certificates end (w08). **Two more are in `conformance-sitting/vectors.json`** (22 Nov): w04's inputs with the digest the token covers, the archive inventory's own, `not_checked` (s95); and w01's with the root's own file given as the chain file, which adds nothing to the path, so the intermediate on it is the one the token carries: `established`, with w01's fields (s96). w01 to w07, s95 and s96 are checked as at 2026-10-22T12:00:00Z, and w08 as at 2038-06-01T00:00:00Z. `vectors.json` gives each one's expected outcome and fields, in the forms above. The root and the intermediate come from inside the archive evidence package: run `tar xzf witness/archive/2e9a579b….tar.gz`, then use `witness-package-2e9a579b683d/trust/digicert/root-2026-10-14.pem` and `chain-2026-10-14.pem`.

### 7.6 From a record to the inventory

Whether a record is covered by an inventory is a walk of nine steps, made with bytes only and no clock [coverage.js:1-17, 29-117]. Each step either passes or ends the walk with an outcome and a code (22 Nov, the words from the vectors):
- **a step that passes** has the status `ok`;
- **the step that ends the walk** has its outcome's word as its status: `refused`, `not_covered` or `not_checked`;
- **every step after it** is `not_checked`;
- **a walk that ends `covered`** has every step `ok`;
- the result's **`path`** is the archive path of step 3, or null where the walk ended before step 3.

**An input missing** (22 Nov). A line, record or inventory not given, or not readable, refuses the walk at its own step, with that step's code: the line at step 1 (`line_malformed`), the record at step 2 (`record_digest_mismatch`), the inventory at step 4 (`inventory_malformed`). A day file not given, missing or unreadable is step 6's `not_checked`, `manifest_unavailable`: unread is not mismatched. **Built in checker 0.7.0** (the builder's `b306ce14`, not live; s91 to s94). Until 0.7.0 goes live, the live reference refuses a missing record at step 1, as `line_malformed` [coverage.js:59].

The steps:

| # | Step | Ends the walk with |
|---|---|---|
| 1 | `line_parsed`: the line reads as check 3 reads it (§6.4); `artifactType` matches `^[a-z][a-z0-9_]*$`; `timestamp` names a real day (§5.1; G28, fixed 29 Oct; s04); `sha256` is `sha256:` and 64 hex; `key` is a non-empty string | refused, `line_malformed` |
| 2 | `record_digest`: the record's seal (§3) equals `L.sha256` | refused, `record_digest_mismatch` |
| 3 | `archive_path`: `manifest/<artifactType>/<date>.jsonl`, from the line, never from the bundle's file name | none |
| 4 | `inventory_parsed`: the inventory reads strictly (§7.2) | refused, `inventory_malformed` |
| 5 | `path_listed`: the inventory lists that path | not_covered, `path_not_listed` |
| 6 | `manifest_available`: the day file at the listed version is given, and read | not_checked, `manifest_unavailable` |
| 7 | `manifest_version`: the version label the file was given with equals, as text, the inventory's version decoded from base64url. The label is the word of whoever fetched the file; what binds the file to the inventory is step 8 | refused, `manifest_version_mismatch` |
| 8 | `manifest_digest`: its SHA-256 is the listed one | refused, `manifest_digest_mismatch` |
| 9 | `line_present`: the line, with one final LF removed if it has one (c08), is a whole line of the file, compared as bytes after splitting the file on LF bytes; the file MUST end in LF | covered, `covered` (the step `ok`); else not_covered, `line_absent`; an unterminated file: refused, `manifest_incomplete` |

The four outcomes are `covered`, `not_covered`, `not_checked` and `refused`. Nothing is inferred from `not_covered` about when a record was made [coverage.js:12-17]. A covered record together with an established timestamp over the same inventory means the record's line existed by the token's time.

**By hand.** Steps 2, 5 and 8 are `openssl dgst -sha256` and reading the inventory's line for the path. Step 9 is `LC_ALL=C grep -cxF -f <line file> <day file>`, which prints 1 or more when the line is there. In the C locale the comparison is by bytes.

**The coverage vectors** are c01 to c08 in `conformance-v0.1/vectors.json`, unchanged (draft 0.2 §7.6 describes each), and s04 in `conformance-sitting/vectors.json`: the reference record's line with its timestamp made `2026-02-30`, refused at step 1, `line_malformed`. **Five more are there** (22 Nov): s90, the line's timestamp with text after its `Z` (`2026-10-11T15:13:06.451Z[UTC]`), refused at step 1, `line_malformed`; and c01's inputs with one of them named at a path where no file is: the day file (s91), `not_checked`, `manifest_unavailable` at step 6; the line (s92), refused at step 1, `line_malformed`; the record (s93), refused at step 2, `record_digest_mismatch`; the inventory (s94), refused at step 4, `inventory_malformed`. The synthetic inventory of c01 to c04 and c06 to c08 was timestamped by a throwaway test authority, and that token is not among the vectors. The real archive's day files at the versions its inventories list are not public files, so the walk cannot be completed over a real record from the vectors alone (c05; G17).

---

## 8. Conformance

### 8.1 What is handed over

Hand over this document, the folder `assurance/fixtures/` and the folder `shared/assurance/schemas/published/`, keeping their paths. Nothing else is needed: no code of the lab's, no network, no account. The tools needed are OpenSSL 3.0 or later, `sha256sum`, `tar` and `grep`.

**Four files the fixtures carry are the lab's own, not part of the contract** (22 Nov): `assurance/fixtures/conformance-sitting/make.js` (how the sitting's bundles were made), `assurance/fixtures/historical/vendor-exit-0.2.sh`, `assurance/fixtures/proving-ground/vendor-exit.sh`, and `assurance/fixtures/proving-ground/verify-output.json` (one result of the lab's checker). A checker needs none of them, and does not open them: a checker written from this text is the test of the text.

**Keep every byte.** Several fixture files end their lines with CR LF on purpose (the Durham original and the bundles that carry it). Copy the folders as bytes, never through a tool that converts line endings; the folders' `.gitattributes` files mark them so that git does not [`assurance/fixtures/durham/README.md`].

| Folder | Holds |
|---|---|
| `assurance/fixtures/conformance-v0.1/` | draft 0.1's and 0.2's vectors, kept byte for byte: `vectors.json`, two checksum files (`checksums.sha256` for the folder, `checksums-fixtures.sha256` for the files the vectors name in `proving-ground/` and `historical/`), `bundles/`, `coverage/`, `witness/` |
| `assurance/fixtures/conformance-sitting/` | the core sitting's vectors: `vectors.json` (s01 to s105), `checksums.sha256`, `bundles/`, `archives/` (s97 and s98, kept as tar archives), `coverage/`, `maps/` (s103's map), and `make.js`, how each bundle was made (code, for the record; a checker needs none of it) |
| `assurance/fixtures/proving-ground/` | the reference record of 2026-10-11, its line, its snapshot, custody, and its bundles in formats 0.1 and 0.2 |
| `assurance/fixtures/historical/` | four more records with their lines, custody files and 0.2 bundles; `commits-excerpt.json`, the map the debate vectors are checked with (Annex A.3) |
| `assurance/fixtures/durham/` | the Durham original, G.S. 115C-242's page, 7,619 bytes, `sha256:b87471c4…f9157`, named by its fingerprint |
| `shared/assurance/schemas/published/` | every published schema, each named by the SHA-256 of its bytes (§6.5): a checker's own copies, to be checked against their names before use |

License: the vectors and fixtures CC0 1.0 (§10).

### 8.2 The bundle vectors

**Agreement** (both folders): a bundle vector agrees when the verdict and, for every check listed, the check id, status and code are equal, in the same order. Reason sentences are informative and never compared. A coverage vector agrees on outcome, code and every step's status.

**The first folder,** `conformance-v0.1/`: 88 bundle vectors (p01 to p15, n01 to n73), 8 coverage, 8 witness and 6 filename vectors, made by the reference at `cc62aa7e`. Each entry in its `vectors.json` gives its folder, its change (`mutation`) and every check's expected result. Draft 0.2 §8.2 describes them in tables.

**The second folder,** `conformance-sitting/`: 97 bundle vectors, 6 coverage vectors and 2 witness vectors, s01 to s105, each naming the gap its rule decides (`decided`) and the rule in a sentence (`rule`). s01 to s51 were made in the core sitting's stops 1 to 5a:

| Vectors | What they decide | Section |
|---|---|---|
| s01 | a key part that is not text (G29) | §6.4 check 5 |
| s02 | `generatedAt` in the ECMAScript date-time format, a real day and time (G11) | check 6 |
| s03, s04 | an impossible day in a line's timestamp (G28): the derivation and the walk | §5.1, check 6, §7.6 |
| s05 to s07 | the checksum list unsorted, a file named twice, no final LF (G26) | §6.2, check 1 |
| s08 to s14 | values of the wrong shape (G30) | §2.1, §6.4 |
| s15, s16 | a member named twice, bytes not UTF-8 (G10) | §2.1 |
| s17 | the index line filed under another day (G7) | check 3 |
| s18 | a schema version the kind does not list (F-28) | check 7 |
| s19 | a format 0.3 bundle whose record has no links (G23) | check 8 |
| s20 to s31 | receipts and readings, made up and the Durham pair: carried, not carried, wrong bytes, a broken link (G23), declaring contract 0.2.0 | check 8, §6.5 |
| s32 to s43 | s20 to s31 made again, declaring 0.3.0, with the same results | check 8, §6.5 |
| s44, s45 | a contract version the checker does not know (0.4.0, 1.0.0), links or none (G4) | §1.4, check 8 |
| s46 | two links of different types to one target not carried, stated once (G23) | check 8 |
| s47 to s51 | the debate at 1.4.0: its sealed name; no `contractVersion`; a link, in format 0.3; sealed before midnight and filed after; named by the session's rule (G4) | §4.2, check 5, check 7 |

**s52 to s87, made in stop 5b** (the builder's branch, `fff1d369`, `a4959c60` and `072c5125`; the design session, 22 Nov): s52 to s85 are §8.5's first group, and s86 and s87 were kept from the fuzz test, valid changed bundles that pass. Each rule is given as `vectors.json` gives it; the expected column names every check that is not plainly `ok`:

| Vector | Its rule | Expected |
|---|---|---|
| `s52-g27-p14-map-not-covering-its-commit` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is. With the map nothing moves. Before (0.6.0), with no map, check 6 compared the four under bundle.json's own claim of the commit's snapshot, named in the result's history as not established, and passed Supersedes `p14-historical-2026-10-10`. | `pass`; without the commit list, `unresolved`: projection-consistency not_checked `resolution_not_covered`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s53-g27-p11-map-not-covering-its-commit` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is. With the map nothing moves. Before (0.6.0), with no map, check 6 compared the four under bundle.json's own claim of the commit's snapshot, named in the result's history as not established, and passed Supersedes `p11-reference-v0.2`. | `pass`; without the commit list, `unresolved`: projection-consistency not_checked `resolution_not_covered`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s54-g27-p13-map-not-covering-its-commit` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is. With the map nothing moves. Before (0.6.0), with no map, check 6 compared the four under bundle.json's own claim of the commit's snapshot, named in the result's history as not established, and passed Supersedes `p13-historical-2026-10-05`. | `partial`: source pass `historical_snapshot_not_committed`; instrument not_checked `historical_snapshot_not_committed`; invariants not_checked `historical_snapshot_not_committed`; without the commit list, `unresolved`: projection-consistency not_checked `resolution_not_covered`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s55-g27-p15-map-not-covering-its-commit` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is. With the map nothing moves. Before (0.6.0), with no map, check 6 compared the four under bundle.json's own claim of the commit's snapshot, named in the result's history as not established, and passed Supersedes `p15-historical-2026-10-11`. | `pass`; without the commit list, `unresolved`: projection-consistency not_checked `resolution_not_covered`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s56-g27-compared-member-edited` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is; a compared member that differs fails check 6, projection_mismatch, with the map and without it, so that check 6 is the check that fails. 0.6.0 gives the same result: this vector holds that step 5 still compares every other member, so a checker that leaves out more than the four passes it and disagrees | `fail`: projection-consistency fail `projection_mismatch`; without the commit list, `fail`: projection-consistency fail `projection_mismatch`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s57-g27-s49-format-0-3-map-not-covering-its-commit` | G27 removed at contract 0.3.0 (the owner, 18 Nov; built in stop 5b; the spec's §6.4, check 6, step 5): where this checker's map does not cover the record's commit, in formats 0.2 and 0.3, the four members the profile derives from the resolution (assurance.instrumentMatch, provenance.instrument, verification.verdict, verification.codes) are left out on both sides and not read, and every other member compared; with none differing, check 6 is not_checked, resolution_not_covered, and the verdict stays unresolved, as source already is. Format 0.3 is the one case where a result moves: before (0.6.0), with no map, check 6 took no claim and compared every member, so this right bundle failed, projection_mismatch, and its verdict was fail; from 0.7.0, check 6 is not_checked and the verdict unresolved. With the map nothing moves | `pass`; without the commit list, `unresolved`: projection-consistency not_checked `resolution_not_covered`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s58-g32-checksums-not-utf-8` | the checksum list's bytes are read as strictly as JSON is (G32; the owner, 18 Nov; built in stop 5b; the spec's §6.2): bytes that are not valid UTF-8 are checksums_unreadable, never decoded with U+FFFD in their place (before, 0.6.0 decoded the list with U+FFFD for FF, read it as naming a file not carried, and said checksums_mismatch) | `fail`: bundle-integrity fail `checksums_unreadable` |
| `s59-g23-link-a-third-member` | a link is an object with exactly the own members type and target; any other member makes the links relations_malformed, the first failure of check 8 | `fail`: references fail `relations_malformed`; profile pass `core_by_design` |
| `s60-g23-link-type-unknown` | a link's type is derivedFrom or partOf; any other is relations_malformed. The envelope schema names the two types as well, so check 7 fails too, schema_rejected | `fail`: schema fail `schema_rejected`; references fail `relations_malformed`; profile pass `core_by_design` |
| `s61-g23-link-target-a-second-member` | a link's target is an object with exactly the one own member sha256, a string of the form sha256: and 64 lowercase hex; anything else is relations_malformed | `fail`: references fail `relations_malformed`; profile pass `core_by_design` |
| `s62-g23-links-the-same-pair-twice` | a link is identified by its pair (type, target.sha256); the same pair twice in one record is relations_malformed, even with its target carried | `fail`: references fail `relations_malformed`; profile pass `core_by_design` |
| `s63-g23-links-in-format-0-2` | a record with links is bundled in format 0.3; in a bundle of any other format, at least one link is relations_need_newer_format | `fail`: references fail `relations_need_newer_format`; profile pass `core_by_design` |
| `s64-g23-not-carried-not-a-list` | bundle.json's notCarried, when present, is a list; anything else is not_carried_malformed | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s65-g23-not-carried-a-third-member` | each entry of notCarried is an object with exactly the own members target and reason; any other member is not_carried_malformed | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s66-g23-not-carried-reason-unknown` | a statement's reason is not_servable or too_large; any other is not_carried_malformed | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s67-g23-not-carried-target-no-link-names` | a statement names a link's target; one naming a target no link names is not_carried_malformed | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s68-g23-not-carried-target-carried` | a target stated not carried must not be carried; a statement of a target the bundle carries is not_carried_malformed | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s69-g23-not-carried-stated-twice` | one statement per target: a target stated twice is not_carried_malformed (s46: even where two links of different types name it) | `fail`: references fail `not_carried_malformed`; profile pass `core_by_design` |
| `s70-g23-linked-file-deeper` | a carried target's path is linked/ followed by 64 lowercase hex and nothing else; a file deeper is linked_unnamed | `fail`: references fail `linked_unnamed`; profile pass `core_by_design` |
| `s71-g23-linked-name-upper-case` | a carried target is named in lowercase hex; a file named in upper-case hex is linked_unnamed, found before any link is checked | `fail`: references fail `linked_unnamed`; profile pass `core_by_design` |
| `s72-g23-later-link-fails-after-one-not-carried` | which result wins: any failure, then contract_unknown, then link_not_carried. A carried target whose bytes do not hash to its name is relation_target_mismatch even when an earlier link's target was not carried | `fail`: references fail `relation_target_mismatch`; profile pass `core_by_design` |
| `s73-g4-contract-unknown-and-a-link-not-carried` | with no failure, a contract version this checker does not know is said first: not_checked, contract_unknown, outranking link_not_carried | `partial`: references not_checked `contract_unknown`; profile pass `core_by_design` |
| `s74-g4-contract-version-0-03-0-with-links` | "at or after" reads three parts of decimal digits as numbers, so 0.03.0 is at or after 0.3.0 and its links are allowed; "knows" compares the string exactly, so 0.03.0 is not known: not_checked, contract_unknown, and the verdict partial | `partial`: references not_checked `contract_unknown`; profile pass `core_by_design` |
| `s75-g4-contract-version-a-number-with-links` | a contract version that is not a string is not at or after anything, so a record with links is relations_need_newer_contract; the envelope schema wants a string, so check 7 fails too, schema_rejected | `fail`: schema fail `schema_rejected`; references fail `relations_need_newer_contract`; profile pass `core_by_design` |
| `s76-g4-contract-version-v-prefix-with-links` | a contract version not of the form MAJOR.MINOR.PATCH in full is not at or after anything, so a record with links is relations_need_newer_contract; the envelope schema's pattern refuses it too, schema_rejected | `fail`: schema fail `schema_rejected`; references fail `relations_need_newer_contract`; profile pass `core_by_design` |
| `s77-g33-claims-array-index-name-first` | check 9 reads assurance's members in ECMAScript's own-key order, array-index names first: "2" comes before "x", so the first problem is "2", true but no capability, claim_unsupported, not "x"'s value, which is not a boolean (assurance_flags_malformed). Check 6 fails too: the two members are not derived | `fail`: projection-consistency fail `projection_mismatch`; claims fail `claim_unsupported` |
| `s78-g26-checksums-utf-16-order` | the checksum list is sorted in UTF-16 code-unit order (the owner, 18 Nov): U+10000 (D800 DC00) sorts before U+FFFF. A checker sorting by code point reads the list as not sorted and disagrees; files beside the bundle's own are carried and checked like any other | `pass` |
| `s79-g26-checksums-crlf` | every line of the checksum list ends with LF; with the final LF removed and the list split on LF, each line matching the form with ECMAScript's "." (no CR): a line ending CR LF makes the list checksums_unreadable | `fail`: bundle-integrity fail `checksums_unreadable` |
| `s80-g6-slug-ascii-letters-only` | the slug keeps the 62 ASCII letters and digits only: the Kelvin sign, the long s and the e acute are each replaced, even where case-insensitive matching would read the first two as k and s; the name rebuilt from the record's bytes equals the carried one, and the bundle passes | `pass` |
| `s81-g4-sealed-time-hour-24` | a sealed time is a real instant in exact form: hour 24 is not one, so the sealed name cannot be made and check 5 fails, key_mismatch | `fail`: key fail `key_mismatch` |
| `s82-g4-sealed-time-second-60` | a sealed time is a real instant in exact form: a leap second, :60, is not one, so check 5 fails, key_mismatch | `fail`: key fail `key_mismatch` |
| `s83-g4-sealed-time-29-february-common-year` | a sealed time names a day that exists: 29 February only in a leap year, so check 5 fails, key_mismatch | `fail`: key fail `key_mismatch` |
| `s84-g6-slug-field-not-text` | a slug field that is not text (a non-zero number here) refuses the save; a checker fails such a record's sealed name, key_mismatch, whatever name it carries | `fail`: key fail `key_mismatch` |
| `s85-g4-debate-1-4-0-declaring-0-2-0` | a record declares the contract version it was made under, within §1.4's rule: a 1.4.0 debate with no links may declare 0.2.0, a version this checker knows, and passes (stop 5a's outside read; the design session, 19 Nov) | `pass` |
| `s86-g26-bundle-json-another-layout` | bundle.json is read as JSON and compared as a value with its derivation (§6.4, check 6), never as text: another layout of the same value, with the checksum list made over its bytes, passes as its base does. A checker that compared bundle.json's bytes, or the generator's layout, would fail it | `pass` |
| `s87-g23-receipt-words-changed-sealed-again` | a record's content is its maker's: a receipt changed and then sealed, filed and bundled again is a new, consistent record, and checked by the core alone it passes, as s32 does. What the checks hold is that the bytes, the seal, the line and the bundle agree, not what the record says | `pass`: profile pass `core_by_design` |

**s88 to s105, made after the outside checks of 22 Nov** (the builder's branch, `7ca6ca69`, `b306ce14`, `552c6b1b` and `db1b9121`; the design session, 22 Nov): the vectors §8.5 owed from those checks. s90 to s94 are coverage vectors (§7.6), and s95 and s96 witness vectors (§7.5). s97 and s98 are kept as tar archives, since a checkout cannot hold their folders: unpack each into an empty folder and check the bundle it holds, as its `mutation` says. Each rule is given as `vectors.json` gives it, except s95's last sentence, said here in this text's own words:

| Vector | Its rule | Expected |
|---|---|---|
| `s88-g28-line-timestamp-text-after-its-z` | an index line's timestamp names a day only when the whole of it has the line schema's form (YYYY-MM-DDTHH:mm:ss, an optional fraction, then Z, and nothing after) and names a real day and time (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): otherwise no day is named, the carried index file's name cannot be derived, and check 6 is kernel_underivable; check 7 refuses the line by its schema. Before (0.6.0, and 0.7.0 as first built), a timestamp real for its first nineteen characters named that day whatever followed, so check 6 derived the kernel and passed | `fail`: projection-consistency fail `kernel_underivable`; schema fail `schema_rejected`; without the commit list, `fail`: projection-consistency fail `kernel_underivable`; schema fail `schema_rejected`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s89-g28-line-timestamp-offset-not-z` | an index line's timestamp names a day only when the whole of it has the line schema's form (YYYY-MM-DDTHH:mm:ss, an optional fraction, then Z, and nothing after) and names a real day and time (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): otherwise no day is named, the carried index file's name cannot be derived, and check 6 is kernel_underivable; check 7 refuses the line by its schema. Before (0.6.0, and 0.7.0 as first built), a timestamp real for its first nineteen characters named that day whatever followed, so check 6 derived the kernel and passed | `fail`: projection-consistency fail `kernel_underivable`; schema fail `schema_rejected`; without the commit list, `fail`: projection-consistency fail `kernel_underivable`; schema fail `schema_rejected`; source unresolved `archive_coverage_unresolved`; instrument unresolved `archive_coverage_unresolved`; invariants unresolved `archive_coverage_unresolved` |
| `s90-g28-walk-line-timestamp-text-after-its-z` | the walk reads the line's timestamp as the bundle's checks do: only the whole of the line schema's form, naming a real day and time, names a day; anything else is line_malformed at step 1 (stop 5b's outside read; the design session, 22 Nov). Before, the first nineteen characters named the day, the walk went on, and it ended not covered at line_present, the changed line not being a line of the day file | `refused`, `line_malformed` at step 1 (a coverage vector) |
| `s91-g34-walk-day-file-not-there` | an input of the walk that is named and not there (or not readable) is given as not given (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): the line, the record and the inventory are refused at their own steps (line_malformed at 1, record_digest_mismatch at 2, inventory_malformed at 4), and the day file is not checked, manifest_unavailable at 6, since unread is not mismatched. Before, the lab's readers stopped with an error on a file not there, and a record not given was refused at step 1 | `not_checked`, `manifest_unavailable` at step 6 (a coverage vector) |
| `s92-g34-walk-line-not-there` | an input of the walk that is named and not there (or not readable) is given as not given (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): the line, the record and the inventory are refused at their own steps (line_malformed at 1, record_digest_mismatch at 2, inventory_malformed at 4), and the day file is not checked, manifest_unavailable at 6, since unread is not mismatched. Before, the lab's readers stopped with an error on a file not there, and a record not given was refused at step 1 | `refused`, `line_malformed` at step 1 (a coverage vector) |
| `s93-g34-walk-record-not-there` | an input of the walk that is named and not there (or not readable) is given as not given (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): the line, the record and the inventory are refused at their own steps (line_malformed at 1, record_digest_mismatch at 2, inventory_malformed at 4), and the day file is not checked, manifest_unavailable at 6, since unread is not mismatched. Before, the lab's readers stopped with an error on a file not there, and a record not given was refused at step 1 | `refused`, `record_digest_mismatch` at step 2 (a coverage vector) |
| `s94-g34-walk-inventory-not-there` | an input of the walk that is named and not there (or not readable) is given as not given (stop 5b's outside read; the design session, 22 Nov, design branch 20d6db83): the line, the record and the inventory are refused at their own steps (line_malformed at 1, record_digest_mismatch at 2, inventory_malformed at 4), and the day file is not checked, manifest_unavailable at 6, since unread is not mismatched. Before, the lab's readers stopped with an error on a file not there, and a record not given was refused at step 1 | `refused`, `inventory_malformed` at step 4 (a coverage vector) |
| `s95-g34-witness-digest-and-no-request` | a token checked against a digest given in place of a request (§7.5; stop 5b's outside read, the design session, 22 Nov, design branch 20d6db83) is checked in every step that needs no request, and its binding to a request, the nonce, cannot be: not_checked when no step that can run fails (w04, a digest the token does not cover, is not_established). Before, the lab's checker asked the tool alone, and a token the tool accepted it called established | `not_checked` (a witness vector) |
| `s96-g34-witness-chain-file-off-the-path` | the signer's path is built from the token's own certificates and the chain file together (§7.5 step 8; stop 5b's outside read, the design session, 22 Nov): the chain file given here holds only the anchor, so the intermediate comes from the token, and the timestamp is established with w01's facts. A checker taking the chain file alone, and the token's certificates only when none is given, names no path and disagrees | `established`, with w01's fields (a witness vector) |
| `s97-g34-file-name-not-utf-8` | a file in the bundle whose name is not UTF-8 is a file the checksum list does not name, since the list's bytes are UTF-8 (G32; stop 5b's outside read, the design session, 22 Nov, design branch 20d6db83): checksums_mismatch, never a name decoded with U+FFFD in its place, never skipped. Before, the lab's checker stopped with an error on such a folder, its reader decoding the name and then failing to open it | `fail`: bundle-integrity fail `checksums_mismatch` |
| `s98-g34-folder-empty` | a bundle that is a folder with no file in it is folder_empty at check 1, and carries no record, record_file_missing at check 2; every core check after needs a file and is not_checked, inputs_unavailable; with no record no profile is selected, so no profile check is listed (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: bundle-integrity fail `folder_empty`; record-bytes fail `record_file_missing`; commitment not_checked `inputs_unavailable`; identity not_checked `inputs_unavailable`; key not_checked `inputs_unavailable`; projection-consistency not_checked `inputs_unavailable`; schema not_checked `inputs_unavailable`; references not_checked `inputs_unavailable`; claims not_checked `inputs_unavailable` |
| `s99-g34-bundle-version-unknown` | a bundle.json naming a format this checker has no projection for is bundle_version_unknown at check 1, and check 6, having no projection to derive, is not_checked, inputs_unavailable (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: bundle-integrity fail `bundle_version_unknown`; projection-consistency not_checked `inputs_unavailable` |
| `s100-g34-commit-mismatch` | check 8 compares bundle.json's provenance.code.commit with the commit the record carries: a well-formed other commit is commit_mismatch; check 6 fails too, projection_mismatch, the commit being a derived member (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: projection-consistency fail `projection_mismatch`; references fail `commit_mismatch` |
| `s101-g34-snapshot-unreadable` | a carried snapshot that does not parse, for a commit the map names a snapshot for, is source fail snapshot_unreadable, and the material result of instrument and invariants is not_checked with the same code (Annex A.3); check 6 fails too, the instrument entry derived from the carried snapshot differing from bundle.json's (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: projection-consistency fail `projection_mismatch`; source fail `snapshot_unreadable`; instrument not_checked `snapshot_unreadable`; invariants not_checked `snapshot_unreadable` |
| `s102-g34-snapshot-not-expected` | a snapshot carried for a commit the map shows had none is source fail snapshot_not_expected, and instrument and invariants not_checked with the same code (Annex A.3); check 6 fails too, the derived instrument entry differing (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: projection-consistency fail `projection_mismatch`; source fail `snapshot_not_expected`; instrument not_checked `snapshot_not_expected`; invariants not_checked `snapshot_not_expected` |
| `s103-g34-snapshot-malformed` | the carried snapshot is the one the map names for the commit and has no fingerprints object: the instrument check fails, snapshot_malformed (Annex A.4 step 4); the invariants check reads no marker from it, so the only invariant switched on is the record's own (request-fallbacks), and it holds (A.6) (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: instrument fail `snapshot_malformed` |
| `s104-g34-stop-reason-absent` | a debate record with no stopReason fails the run check, stop_reason_absent (Annex A.5), and nothing else: the record's schema does not require it (stop 5b's outside read: a code the text names and no case expected; the design session, 22 Nov, design branch 20d6db83) | `fail`: run fail `stop_reason_absent` |
| `s105-g23-relations-null` | relations null is not an empty list (§2.5; the design session, 22 Nov, design branch c7dbbb09, correcting its own note of that day; the spec's 5a4d32cf): absent and [] mean no links, and anything else under the name, null included, is malformed, so check 8 fails it, relations_malformed; the envelope schema wants a list, so check 7 fails too, schema_rejected; the format 0.3 projection derives [] for a relations that is not a list, so check 6 passes. The checker already read it so: no code change | `fail`: schema fail `schema_rejected`; references fail `relations_malformed`; profile pass `core_by_design` |

**Supersession.** A vector whose result a decision changed is never edited. A new vector names the same bundle with the result decided now, under `supersedes`, and the old one stays as the record of what the reference did before:
- s08 supersedes n63, s09 n64, s10 n67, s11 n68, s12 n69, s13 n70, s15 p07, s16 p08, s18 n32, s19 n06;
- s52 to s55 supersede p14, p11, p13 and p15, whose results without the commit list G27's removal changes (their results with it stand);
- s32 to s43 supersede s20 to s31 one for one. s20 to s31 declare contract 0.2.0. Where they carry links, their bundles now fail check 8 with `relations_need_newer_contract`, and their entry's `supersededNow` gives the result they give now.

A conforming checker is held to the newest result for every bundle:
- a superseded vector of the first folder takes its replacement's expected result;
- a superseded vector of the second folder takes its `supersededNow`.

**What made each one.** Every bundle of the second folder was made by `make.js` from a committed fixture with one change, or from records made up in `make.js` and saying so in their own words, by the lab's own generator. Each bundle carries the checker number it was made under. `node assurance/fixtures/conformance-sitting/make.js --check`, in a clone, says whether today's code makes the same bytes.

### 8.3 The procedure a stranger runs

1. **The vectors are intact.** In `conformance-v0.1/`, run `sha256sum -c checksums.sha256` and `sha256sum -c checksums-fixtures.sha256`. In `conformance-sitting/`, run `sha256sum -c checksums.sha256`. Every line MUST say OK. In `durham/`, the one file MUST hash to its name.
2. **Read both `vectors.json` files.** Every path in them is relative to the folder that holds `assurance/`.
3. **Bundles.** For each entry of `bundles` in both files, run your checker on `path`, giving it the map at `map`. Where `path` is null, unpack the tar archive at `archive` into an empty folder and run it on the bundle there (s97, s98). Compare the verdict and the list of checks (id, status, code, in order) with the result §8.2 holds it to. Where `expectedWithoutMap` is present, run again with no map and compare with that.
4. **Refusals.** Give your checker a URL, and then a path to a file instead of a folder. Each MUST be refused before anything is read.
5. **Witness.** Unpack the archive package as §7.5 says. For each entry of `witness` in both files, run §7.5 by hand or with your checker, as at the entry's `attime`. Compare the outcome and, for an established one, the fields under `expected`. Never compare OpenSSL's words.
6. **Coverage.** For each entry of `coverage` in both files, run the walk of §7.6 on its `inputs`, and compare the outcome, the code and each step's status.
7. **Filenames,** if you write a writer: for each entry of `filenames`, derive the filename, key and day file from `inputs` by the historical helper's rule (§4.2: the session rule, with the older kinds' prefix for a type no kind registers; §4.1; §5.2), and compare. f06 expects a refusal. A writer of contract 0.3.0 itself names only registered kinds (§5.4).
8. **By hand.** For one positive bundle, run its `VERIFY.md` commands.
9. **Report.** For every vector, say whether you agree and give your result. For every disagreement, name the section of this text you followed. List every place where this text was unclear, ambiguous or silent, by section. That report is the test of this document (§1.4).

### 8.4 How the expected results were made, and what they are

- **The first folder's** results are what the reference printed at `cc62aa7e`, defects included: bundle results with the map given explicitly; coverage results by `coverage.js`; witness results by OpenSSL 3.0.13 and the rule of §7.5, each as at its own `attime`. Draft 0.2 §8.4 says how p04 to p06, n72 and n73 were written.
- **The second folder's** results were decided from each rule, not taken from the reference's output, and the reference was then held to them (G22). Each bundle of stop 1 was also checked against the code before its fix, which gave another result, so each vector tells the two apart.
- **The gate runs both folders** on every change to the checker, the superseded vectors held as §8.2 says (`shared/assurance/test/conformance-vectors.test.js`, on the builder's branch).

### 8.5 The rules a second language could get wrong, and their vectors

Every rule a second language could get wrong needs a vector before 1.0 (§1.4), and the two outside checkers of 0.3.0 can agree with ours only where a vector reaches. Each vector is made from the rule, by the builder, who packs the vectors to stand alone (the design session's answer 6, 17 Nov).

**The first group: made by the builder in stop 5b, s52 to s85, before the outside checkers are written** (the owner, 18 Nov; Q4). These are the rules most likely to split two languages, and the rules decided on 18 Nov. Two more, s86 and s87, were kept from stop 5b's fuzz test (§8.2):

| Rule | Where | The vector |
|---|---|---|
| G27 removed: a bundle whose commit this checker's map does not cover, nothing else changed | check 6 step 5, `resolution_not_covered` | s52 to s55: p14's bundle checked without a map, check 6 `not_checked`, verdict `unresolved`; with p11's, p13's and p15's, superseding their `expectedWithoutMap` |
| G27 removed: the same, with a compared member edited | check 6 step 5, `projection_mismatch` | s56: p14's bundle with only `bundle.json`'s `record.source` edited and the checksum list made again, so that check 6 is the check that fails; checked without a map |
| G27 removed, format 0.3: the one case where the rule and today's code differ | check 6 step 5, `resolution_not_covered` | s57: s49 (the 1.4.0 debate with a link) checked without a map, check 6 `not_checked`, verdict `unresolved`. The live 0.6.0 gives check 6 `fail`, `projection_mismatch`, verdict `fail` |
| a checksum list whose bytes are not UTF-8 (G32) | §6.2, `checksums_unreadable` | s58: a list with the byte FF in one path |
| a link that is not `{ type, target }`, an unknown type, a target with a second member, a repeated (type, fingerprint) | check 8 step 3, `relations_malformed` | s59 to s62: one bundle each, format 0.3, contract 0.3.0 |
| a record with links in a format 0.2 bundle | check 8 step 5, `relations_need_newer_format` | s63: a receipt with links bundled as 0.2 |
| a `notCarried` that is not a list; an entry with a third member; an unknown reason; a target no link names; a target carried; a target stated twice | check 8 step 8, `not_carried_malformed` | s64 to s69: one bundle each |
| a file deeper than `linked/<hex>`, or named in upper-case hex | check 8 step 7, `linked_unnamed` | s70, s71: one bundle each |
| a failure in a later link outranks a link not carried earlier | check 8 step 9 | s72: two links, the first not carried, the second's bytes wrong |
| `contract_unknown` outranks `link_not_carried` | check 8 step 10 | s73: s44 with one target not carried |
| `contractVersion` `0.03.0` with links (allowed, unknown); a number; `v0.3.0` | §1.4, check 8 | s74 to s76: one bundle each |
| the order of check 9's problems, array-index names first (G33) | check 9 | s77: `assurance` with `"x": 5` before `"2": true` |
| paths sorted in UTF-16 code units, a character outside the basic plane | §6.2, check 1 | s78: two extra files, U+FFFF and U+10000, listed in UTF-16 order |
| a checksum list with CR LF line ends | §6.2 | s79: the list rewritten with CR LF |
| the slug keeps ASCII letters only (`ſ`, `K`, `é`) | §4.2, check 5 | s80: a 1.4.0 debate whose topic holds them, named correctly |
| a sealed time that is not a real instant (`24:00:00.000`, `:60`, 29 Feb in a common year) | §4.2, check 5 | s81 to s83: one 1.4.0 bundle each |
| a sealed record whose slug field is not text | §4.2, check 5 | s84: a 1.4.0 debate whose topic is a number |
| a 1.4.0 debate with no links declaring contract `0.2.0` | §1.4, §2.2 | s85: passes, the version being the record's to declare within §1.4's rule (stop 5a's outside read; the design session, 19 Nov) |

**Made from the outside checks of 22 Nov** (the design session, 22 Nov: design branch `20d6db83`, `53-stop-5b-outside-checkers.md`; the review session's note of the same day). The builder made each from its rule and checked the lab's checker against it, in checker 0.7.0, not live (`7ca6ca69`, `b306ce14`, `552c6b1b` and `db1b9121`, the builder's branch); where the checker changed, each fails on the code before the change. The package was then built again (§8.2):

| Rule | Where | The vector |
|---|---|---|
| a timestamp real for nineteen characters and malformed after them names no day | §5.1, checks 3 and 6, §7.6 step 1 | s88 (`Z[UTC]` after the time, as Java writes it) and s89 (`+00:00` in place of `Z`, as Python writes it): check 6 `kernel_underivable`, check 7 `schema_rejected`; s90, the walk refused at step 1, `line_malformed` |
| `relations: null` is malformed, not an empty list | §2.5, check 8 | s105: s32's receipt with `relations` null, check 7 `schema_rejected`, check 8 `relations_malformed`; no code change |
| a digest given in place of the request, matching the token | §7.5 | s95: w04's inputs with the archive inventory's own digest, `not_checked` |
| the signer's path from the chain file and the token's own certificates together | §7.5 step 8 | s96: w01 with the root's own file given as the chain file, which adds nothing to the path, so the intermediate is the token's: `established`, with w01's fields. The package holds no empty file, so an empty chain file is untested (below) |
| a file in a bundle whose name is not valid UTF-8 | §6.2, check 1 | s97, kept as a tar archive: `checksums_mismatch` |
| the walk with its day file, line, record or inventory missing | §7.6 | s91 to s94: the day file `not_checked`, `manifest_unavailable` at step 6; the line refused at step 1, `line_malformed`; the record at step 2, `record_digest_mismatch`; the inventory at step 4, `inventory_malformed` |
| the eight codes no case expected | §6.4, Annex A | s98 `folder_empty`, s99 `bundle_version_unknown`, s100 `commit_mismatch`, s101 `snapshot_unreadable`, s102 `snapshot_not_expected`, s103 `snapshot_malformed`, s104 `stop_reason_absent`; none for `snapshot_absent`, which no bundle reaches (§6.7) |

A day file given and unreadable at step 6 (`manifest_unavailable`) carries no vector, since a vector cannot hold a failed read; s91 gives the same answer for one not there.

**Untested, with vectors for the next package and not this one** (the design session, 22 Nov):
- names every object inherits, such as `constructor`, in a profile's lookups (Annex A.4, G31; also in the second group, below);
- a `modelKey` that is not text (Annex A.6), which nothing real carries;
- the historical helper's malformed inputs (§4.2);
- a map the checker refuses, given by the runner (Annex A.3; the command line exits 64, §6.7);
- a checksum list naming a file by its U+FFFD spelling (§6.2);
- an empty chain file (§7.5 step 8).

**The second group, before 1.0, with no vector yet:**

| Rule | Where | A vector that would reach it |
|---|---|---|
| a core-only checker's results | §1.3, §6.5 | `expectedCoreOnly` beside `expected` for every bundle |
| names every object inherits, in a profile's lookups (G31) | Annex A.4, A.6 | an auditor key or model key `constructor` |
| a held derivation reproducing `bundle.json`, with the commit list and without it, for each format the profile derives | check 6 steps 5 and 7 | none can exist while profile 0.2.0 runs; owed with the profile's next version (the builder's test shows both with a scratch profile 0.3.0; G35) |

---

## 9. What the spec does not establish

**9.1 That anything a record says is true.** A seal shows which bytes; a matching instrument snapshot shows which code's material was named. Neither says that a model, an auditor or a narrator was right, nor that a reading quotes its source rightly [verify.js:625-627].

**9.2 Who made a record.** This version has no signatures [verify.js:617]. The key and the index line do not name a producer identity, and a bundle says nothing about who could write to the archive. Until index lines are signed, with the producer named in them, a bundle shows only that its record and its line agree, and that the record's recorded identity fields are present and consistent.

**9.3 What others say about a record.** A record's own links are its provenance: what it was made from, or belongs to, named by fingerprint inside its sealed bytes (§2.5). A statement by someone else about a record (a dispute, a corroboration, an annotation, a supersession) is not part of that record and never changes it. Such a statement belongs in a record of its own, with its maker's identity. No kind for such statements is registered.

**9.4 That the record and its line were not rewritten together.** They are kept in one custody. A match shows only that they agree [verify.js:619]. The witness narrows this for a record whose line is in a timestamped day file (§7), and only from the token's time onward.

**9.5 When a record existed,** except through a timestamp that covers it (§7). A record's own sealed time is its statement (§2.7). **Nor that the archive is complete:** an inventory is a listing as read. **Nor that a line was never dropped:** the store does not enforce append-only (§5.4).

**9.6 That the producer's code ran.** A matching instrument snapshot shows consistency with the repository's material at the commit the record names, not that the process which made the record ran that commit (Annex A).

**9.7 The custody facts.** They are reported and never checked, apart from `keyPrefix` (§6.2; G8).

**9.8 That a link's target is sound, or that the record was made from it.** A checked link shows that the carried bytes have the fingerprint the link names. It does not check the target as a record, and it does not show the derivation happened (§2.5).

---

## 10. License

The owner's decisions of 22 Oct 2026, confirmed on 18 Nov, and the holder's name confirmed on 22 Nov. **The holder is "DeMar Pitman (AEIIEA)"**, for now: an organisation, if one is formed later, would hold later versions (the owner, 22 Nov; design branch `18d32937`). A licence covers only what is the lab's to license.

- **This text** is licensed under the Creative Commons Attribution 4.0 International license (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/). Attribute it as "The AEIIEA record contract, 0.3.0, © 2026 DeMar Pitman (AEIIEA)".
- **The test vectors** are dedicated to the public domain under CC0 1.0 (https://creativecommons.org/publicdomain/zero/1.0/), to the extent of any rights the lab holds in them. This covers the files of `assurance/fixtures/conformance-v0.1/` and `assurance/fixtures/conformance-sitting/` that are the lab's, and the fixture files that either `vectors.json` names where they are the lab's. It does not cover these:
  - **the debate records:** the archive's records, as the archive holds them or sealed again with a change for a vector, and their words wherever another file repeats them. How the archive's records are licensed is not yet decided;
  - **DigiCert's publications,** its timestamp responses and certificates, carried unchanged;
  - **the Durham original,** the North Carolina General Assembly's publication of G.S. 115C-242, carried unchanged, and the statute's words where the Durham reading quotes them.

  Each vector folder's `LICENSE-SCOPE.md` names these files.
- **The checker's code**, `shared/assurance/`, is licensed under the Apache License 2.0 (https://www.apache.org/licenses/LICENSE-2.0). The vendored Go modules, the Go distribution's `wasm_exec.js` and what is compiled into `verify.wasm` stay under their own licences.
- **The package for the outside checkers** (`assurance/outside-checkers/`, stop 5b): its own pages and the witness policy it carries are under CC BY 4.0, and its runner is under the Apache License 2.0 (the owner, 22 Nov). What it carries of the above keeps its own terms.

**None of these covers the archive's records.** How the records themselves are licensed is a separate decision, for later (the owner, 18 Nov).

**The licence files** were added in stop 5b on the builder's branch (`c9367b06`; not on this branch). The licensors' own texts, unchanged, are in `assurance/licences/`, with their sources and digests. `shared/assurance/LICENSE` sits beside the checker's code, and `package.json` says `Apache-2.0` where it said `"UNLICENSED"`. Each vector folder has a `LICENSE` and a `LICENSE-SCOPE.md`. A test holds each text to its digest, and each scope to what the tree carries (G20). Without a license nobody may lawfully implement or redistribute this work, which is why the license is part of the contract and not a nicety (the review session's assessment, §3).

---

## Annex A. The registered profile `symposium-session-assurance` 0.2.0

This annex is the debate's own and not general. A full checker implements it because a kind's row names it (§1.3); a core-only checker leaves it aside (§6.5). Its rules are read from `profile.js`, `resolve.js` and the two frozen derivations. No check here changed in the core sitting except as the gaps say (G9, G31); G27's removal (A.3a) is check 6's. The profile's version is still 0.2.0.

### A.1 Identity

| | |
|---|---|
| name, version | `symposium-session-assurance`, `0.2.0` [profile.js:33-34] |
| applies to | `symposium_session` [profile.js:35] |
| requires | nothing [profile.js:338] |
| material | `instrument/snapshot.json` [profile.js:36, 340] |
| schemas | none of its own since stop 3: the kind's, by the record's version (§2.3) |
| capabilities | `instrumentMatch`, derived as true exactly when `res.state` is `present`, `S` is non-null with a truthy `fingerprints`, and `R.instrumentVersion` is truthy [profile.js:345, 386-392] |
| checks, in order | `source`, `instrument`, `run`, `invariants` [profile.js:348-353] |
| held frozen | 0.1.0 (format 0.1) and 0.2.0 (format 0.2) (A.7) [profile.js:488-495] |

### A.2 The record's commit

The commit "as stated" is `R.instrumentVersion.codeCommit`. It is absent when `instrumentVersion` is absent, is not an object, or has no own `codeCommit` member [profile.js:364-371].

**The commit rule** (check 8, step 2) is that the stated commit is null or 40 lowercase hex. Absent, or anything else, gives `commit_malformed` [profile.js:373-381].

**`locateCommit(R)`** is the stated commit when it is a string, and null otherwise [profile.js:393-398].

**Absent is not null.** The resolution (A.3) reads the commit as stated, never `locateCommit`'s value, so it can tell an absent commit from a null one:
- an absent commit is `commit-malformed`, a failure (n56; with the whole `instrumentVersion` absent, n57);
- a null commit is `commit-unknown`, a disclosed gap that leaves the verdict at most `partial` (p12).

`locateCommit` gives null for both, which is what the projection and check 8's comparison use.

### A.3 The resolution: which instrument the record was made with

**The map** [resolve.js:42-64] is a JSON object. Four of its members are read, and each MUST hold:
- `mapVersion`: `"0.1"`;
- `path`: `"symposium/src/instrument-fingerprints.json"`;
- `scope`: an object whose `heads` is a non-empty list of 40-lowercase-hex commits;
- `commits`: an object, not a list, whose every member name is a 40-lowercase-hex commit and whose every value is 64 lowercase hex digits (a snapshot's SHA-256, with no prefix) or `"absent"`.

**Every other member, at any level, is allowed and not read** (22 Nov): the vectors' map carries `scope.rule`, a sentence. **What refuses the whole map, exactly:** bytes that do not parse as JSON; a value that is not an object; or any of the four rules above failing. A refused map is the caller's error, not a bundle's: the checker checks nothing with it, and the command line exits 64 (§6.7). The reference parses it with ECMAScript's `JSON.parse`, less strictly than §2.1 reads a bundle's files (G36). A checker taken from a deploy commit carries one, and otherwise the caller gives one [resolve.js:65-75; aeiiea-verify.js:30-35]. The vectors give `assurance/fixtures/historical/commits-excerpt.json`. With no map, every record that names a commit is `not-covered`. The result's `map` member says which map was used: the checker's own or one the caller gave, whether it loaded, its digest and its heads; with a caller's map, the `source` check's reason says so [profile.js:307-326, 288-299].

**How anyone checks an entry of the map** (G21). In a clone of the repository, `git show <commit>:symposium/src/instrument-fingerprints.json | sha256sum` prints the entry's hex. Where git says the path does not exist at that commit, the entry is `"absent"`. The vectors' map is an excerpt. **The whole map is published with each deploy:** the live site serves the map its deploy carries, byte for byte, at `/verify/commits.json`; a branch run answers 404 (`explorer/src/routes/verify.js:10, 158-166`; the builder's status of 21 Nov, G21). Each release of the checker names the digest of the map it was released with [releases.json]. What the map says is still the lab's word, which a clone checks entry by entry as above.

**`resolve`** [resolve.js:84-115]. Let `carried` be the lowercase hex SHA-256 of the carried snapshot's bytes, or none. Then, in order:

| # | Condition | State | `res.expected` |
|---|---|---|---|
| 1 | commit is null, and a snapshot is carried | `not-expected` | null |
| 1 | commit is null, and nothing is carried | `commit-unknown` | null |
| 2 | commit absent | `commit-malformed` | null |
| 3 | commit not 40 lowercase hex | `commit-malformed` | null |
| 4 | no map | `not-covered` | null |
| 5 | the map does not name the commit (own members) | `not-covered` | null |
| 6 | the map says `"absent"`, and a snapshot is carried | `not-expected` | `"absent"` |
| 6 | the map says `"absent"`, and nothing is carried | `absent-proven` | `"absent"` |
| 7 | nothing carried | `required-missing` | the map's hex |
| 8 | the carried bytes are unreadable (§2.1, strictly) | `unreadable` | the map's hex |
| 9 | `carried` differs from the map's hex | `mismatch` | the map's hex |
| 10 | otherwise | `present` | the map's hex |

**`outcomeOf`** [resolve.js:120-158] gives the `source` check's result, and the result that `instrument` and `invariants` take instead of running ("material"; none means they run):

| State | source | material |
|---|---|---|
| `present` | pass `ok` | none |
| `absent-proven` | pass `historical_snapshot_not_committed` | not_checked `historical_snapshot_not_committed` |
| `commit-malformed` | fail `commit_malformed` | not_checked `commit_malformed` |
| `commit-unknown` | not_checked `producer_commit_unknown` | not_checked `producer_commit_unknown` |
| `not-covered` | unresolved `archive_coverage_unresolved` | unresolved `archive_coverage_unresolved` |
| `required-missing` | fail `snapshot_missing_required` | not_checked `snapshot_missing_required` |
| `unreadable` | fail `snapshot_unreadable` | not_checked `snapshot_unreadable` |
| `mismatch` | fail `snapshot_mismatch` | not_checked `snapshot_mismatch` |
| `not-expected` | fail `snapshot_not_expected` | not_checked `snapshot_not_expected` |

**The `source` check** [profile.js:288-299] is `not_checked`, `inputs_unavailable`, with no resolution; otherwise it is the source result above.

### A.3a The members derived from the resolution (G27, removed at 0.3.0)

Four members of `bundle.json` rest on the resolution: `assurance.instrumentMatch`, `provenance.instrument`, `verification.verdict` and `verification.codes` (§6.3). Where this checker's map does not cover the record's commit, it cannot derive them. **From contract 0.3.0, check 6 leaves them out and takes nothing of `bundle.json`'s on trust** (§6.4, check 6, step 5: `not_checked`, `resolution_not_covered`, or `fail`, `projection_mismatch` when a compared member differs). This was the owner's word of 12 Nov ("G27's removal at stop 5"), given in full on 18 Nov with the review session's wording. It was built in stop 5b as checker 0.7.0 (`fff1d369`, not live), with the held derivations tried over the compared members (22 Nov).

**Checked with the lab's own map, no record in the archive is in this state.** That is the review session's read-only run of 18 Nov, to be confirmed at stop 5b's candidate. The state shows in a checker without the lab's commit list, as the outside checkers are.

**What the reference does until then, kept here as the record of G27** [profile.js:414-446; verify.js:275-294, 321-324]. When the format is 0.2, `res.state` is `not-covered`, and `bundle.json`'s `provenance.instrument.resolution` is not itself `not-covered`:
1. Let `d` be `bundle.json`'s `provenance.instrument.snapshot`. It must be `"absent"` or 64 lowercase hex, or check 6 fails with `projection_mismatch`.
2. Resolve the record again under a map that names only the record's commit, mapped to `d`.
3. Derive with that resolution, and compare.

The comparison then rests on one fact taken from `bundle.json`: that the commit had that snapshot, or none. The result says so, and the history entry's `claims` names it, `established: false` (stop 3, 11 Nov). A checker of contract 0.3.0 does not do this. For format 0.3 the reference takes no claim and compares every member, so it fails a right 0.3 debate bundle checked without the commit list (§6.4, check 6, step 5); the rule of 0.3.0 corrects that.

### A.4 The `instrument` check

[profile.js:53-175]. Let `iv = R.instrumentVersion` and `fp = S.fingerprints`.

1. `iv` absent or not an object: fail `instrument_block_absent`.
2. The material result of A.3, when there is one, is this check's result.
3. No snapshot: not_checked `snapshot_absent`.
4. `fp` absent or not an object: fail `snapshot_malformed`.
5. Compare the pairs below in order. At the first difference: fail `instrument_mismatch`. Values are compared structurally (§6.3), and a value absent on both sides is equal. **Every lookup into `fp` is of own members only:** a record naming the key `constructor` finds nothing (G31; stop 1, 29 Oct) [profile.js:73-74, 118, 135; compare.js:11-16, 51-62].

| # | Record | Snapshot |
|---|---|---|
| a | `fp.auditors.byKey[iv.auditor.key]` must exist (else a difference at `auditor.key`; an absent key is such a difference, n59); then `iv.auditor.modelId`, `.provider`, `.samplingParams` | that entry's `modelId`, `provider`, `sampling` |
| b | `iv.auditor.promptHashes.system`, `.assessmentTemplate` | `fp.auditor.promptHashes.system`, `.assessmentTemplate` |
| c | `iv.auditor.validationHash`, `iv.auditor.completeness` | `fp.auditor.validationHash`, `fp.auditor.completeness` |
| d | `iv.heuristics.engineVersion`, `.sourceHash` | `fp.heuristics.engineVersion`, `.sourceHash` |
| e | `iv.dialogue.systemPromptHash` | `fp.dialogue.systemPromptHash` |
| f | `iv.dialogue.conditions.turnPromptHash`, `.tokenPolicy`, `.contextTurns` | `fp.dialogue.turnPromptHash`, `.tokenPolicy`, `.contextTurns` |
| g | when `iv.dialogue.conditions` is an object: its `conditionHash` | `"sha256:"` and the hex SHA-256 of the UTF-8 bytes of ECMA-262's `JSON.stringify` of that object without its `conditionHash` member, members in the order the record carries them, no whitespace. That function, with its `Number::toString` and its string escaping, is normative here (G9; p04 to p06, n72, n73) |
| h | the participating models. The keys are the `key` values of `iv.dialogue.conditions.structuralGuidance`, in order and repeats kept, when that is a list whose every entry is an object with a string `key`. Otherwise they are the string `key`s of `R.metadata.models` when that is a list, in order, other entries skipped [profile.js:42-48]. An empty list passes "every entry", so it gives no keys and does not fall back (n58). No keys, or a key count different from the length of `iv.dialogue.models` (an empty list when that is not a list), is a difference. For the model at seat `i` with key `k`: `modelId`, `provider`, `temperature`, `requestProfile`; and the `structuralGuidance` of the first conditions entry whose key is `k` (null when there is none, or its value is null or absent) | `fp.dialogue.models[k]` (which must exist): the same members; its `structuralGuidance` (null when null or absent) |
| i | when `iv.dialogue.conditions.preset.key` is a string: `fp.presets[key]` must exist; then `turns`, `auditMinTurns`, `auditInterval` | that preset's |
| j | `iv.narrator.systemPromptHash` | `fp.narrator.systemPromptHash` |
| k | when `R.diagnostics.finalAudit` is an object: its `policy` | `fp.policies.auditSchedule.final` |

The opener policy, the preset's switches and the narrator's model are reported, never compared.

### A.5 The `run` check

[profile.js:176-190]. This is also the record-alone rule the writer applies before storing a debate (§5.4, step 10).

1. `R.stopReason` is not a non-empty string: fail `stop_reason_absent`.
2. `L.runType` is not `canonical`: pass.
3. `stopReason` is `run_timeout` or `force_stopped`: fail `canonical_abnormal_ending`.
4. Any of these: fail `canonical_unsettled`:
   - `R.summary.isRunning` is not `false`;
   - `R.summary.auditor.auditInProgress` is not `false`;
   - `R.summary.narrator.inFlight` is not `0`.
5. Otherwise: pass.

The producer's settled state at the moment of sealing cannot be reconstructed beyond these exported values.

### A.6 The `invariants` check

[profile.js:192-287]

1. The material result of A.3, when there is one, is this check's result.
2. No snapshot: not_checked `snapshot_absent`.
3. Then each invariant whose marker is on, in this order. The first problem gives fail `invariant_violated`.

| Invariant | Switched on when | Requires |
|---|---|---|
| `final-audit-note` | `fp.policies.auditSchedule.final` is `"terminal"` | `R.diagnostics.finalAudit` is an object with `policy` `"terminal"`, a boolean `ran`, and a `reason` member |
| `request-fallbacks` | `R.diagnostics.requestFallbacks` is present and not null | `R.transcript` is a list; every turn has a `requestFallback` member that is null or a string; `R.diagnostics.requestFallbacks` is an object equal (§6.3, Comparison) to the count, by `modelKey`, of the turns whose `requestFallback` is a non-empty string and whose `modelKey` is set. "Set" means anything but absent, `null`, `false`, `0` or `""` (p09); the count's member names are the `modelKey` values as text, as ECMAScript's `String()` makes them (a string as it is, `5` as `"5"`, `true` as `"true"`, a list's items joined by commas, an object as `"[object Object]"`; 22 Nov), counted from zero on an object with no inherited members (G31). The harness writes text only, and no vector holds another value. A declared entry of `0` is a member the count does not have, so it fails (n60) |
| `opener` | `fp.policies.startOrder.defaultOpenerPolicy` is present and not null | `R.metadata.opener` is an object with a string `policy` |

A marker is never a date. A record made under an earlier instrument, whose snapshot lacks a marker, is not held to that invariant [profile.js:192-206, 255-259].

### A.7 The derivations held frozen

Every derivation this profile was released with is kept, frozen and never edited; the checker's tests pin each file's bytes (F-28 step 1b; stop 3, 12 Nov) [profile.js:488-495]:

**0.1.0, as released with format 0.1 on 2026-10-11** [frozen-0.1.0.js:1-27]. The 0.1 projection reads it, never the profile that runs [kernel.js:99-116]:
- name `symposium-session-assurance` and version `0.1.0`;
- it requires `instrument/snapshot.json`. That is used only to decide `provenance.instrument` in the projection; check 1 uses the running profile's (empty) list;
- `instrumentMatch` is true exactly when `S` has a truthy `fingerprints` and `R.instrumentVersion` is truthy;
- `locateCommit` is as in A.2;
- its instrument member is `{ file: "instrument/snapshot.json", note }`.

With no snapshot carried, the 0.1 projection keeps `provenance.instrument.file`, gives a null `note`, and derives `instrumentMatch` as `false` (§6.3; n61).

**0.2.0, as released with format 0.2 on 2026-10-12** [frozen-0.2.0.js:1-57]: the running 0.2.0's derivation, held so that a later profile version cannot relabel a 0.2 bundle (§6.4, check 6, step 7). Its tests hold it to derive exactly what the running 0.2.0 derives, over every resolution state.

---

## Known gaps

Each gap is stated, with its status at `5d98fad8` (the code live since 21 Nov) as this draft reads the code. Draft 0.2's statement of each is kept there. "The sitting" is the core sitting (`NOTE.md`), in stops; a stop's rule changes are live from its go-live (stop 1, 2 Nov; stop 2, 10 Nov; stop 3, 13 Nov; stop 4, 16 Nov; stop 5a, 21 Nov).

**Priority.**
- **High:** to settle before the two outside checkers, before 1.0, before a kind goes live, or before anything is public.
- **Medium:** two checkers could disagree, or a check is weaker than its words.
- **Low:** later; narrow, or documents only.

| # | Gap | Status at `5d98fad8` | Vectors | Priority now | Recommendation |
|---|---|---|---|---|---|
| G1 | The envelope schema allowed one type | **Closed**, stop 4 (14 Nov): each kind has its own pair, pinned per version; the core pair applies only where no kind is registered | s32 to s45 | — | — |
| G2 | Run types were the debate's three, for every type | **Closed**, stop 2 (10 Nov): each row names its own; each new kind's line schema enumerates its own | s32 to s45 | — | — |
| G3 | F-28: a newer profile would relabel an old bundle; schemas not by the record's own version | **Decided and built**, stop 3 (11 to 13 Nov): schemas by the record's own version; `bundle.json` held to its own format, older derivations held frozen; the history entry beside the verdict (§6.4, §6.7, Annex A.7). The profile is still 0.2.0, so no held derivation has yet excused a difference. Q2 decided 18 Nov: `bundle.json` stays part of the contract | s18; none for the held path (§8.5) | Medium | A vector for the held path with the profile's next version; the builder's dated status below |
| G4 | No record named its contract version | **Built**: `contractVersion` in the three new kinds from their first record (stop 4, 14 Nov) and in debates from 1.4.0 (stop 5a, live 21 Nov); 0.3.0 for links (15 Nov). The 5,016 stored debates name none, and no 1.4.0 debate is in the archive yet: the first comes after stop 5b's two outside checkers (the owner, 21 Nov) | s44, s45, s47, s48 | — | — |
| G5 | The registry lived in five places | **Closed**, stop 2: one file, `kinds.js`, read by the writer, the exporter, the checker and the Explorer, with a test holding every copy to it | — | — | — |
| G6 | The slug came from a debate's body field | **Closed**, stop 2: each row's `slugFrom` | — | — | — |
| G7 | The carried index file's name was not checked against the line's day | **Closed**, stop 1 (29 Oct): `index_line_misfiled`. The custody file's `index.path` stays reported, not checked (30 Oct) | s17 | — | — |
| G8 | The key prefix is declared by the bundle's own custody file | **Open.** Since stop 5a every key is relative and a store's prefix sits at its edge (§4.1); check 5 still adds custody's `keyPrefix` | p01, n23 | Low | At the next contract version, compare the key with no prefix and supersede p01 and n23 |
| G9 | `conditionHash` is recomputed with ECMAScript's `JSON.stringify` | **Written here as normative** (Annex A.4 g); the code is unchanged | p04 to p06, n72, n73 | Low | For any new hash over JSON, a published canonical form such as RFC 8785 |
| G10 | JSON was read as ECMAScript reads it | **Closed**, decided strict on 28 Oct, built in stop 1 | s15, s16 (superseding p07, p08) | — | — |
| G11 | `generatedAt` was tested with `Date.parse` | **Closed**, stop 1 | s02 | — | — |
| G12 | `PORTABLE_BUNDLE_V0_1.md` differs from the code | **Stands**, documents: this text replaces it for the rules | — | Low | None |
| G13 | The fixtures' notes against the code (draft 0.2's four items) | **Open** as far as `NOTE.md` records | — | Low | A dated correction note beside each README, never an edit, on the owner's word |
| G14 | `ARTIFACT_CONTRACT.md`'s rule 4 | **Closed**: dated amendments, 10 and 14 Nov [ARTIFACT_CONTRACT.md:54-68] | — | — | — |
| G15 | The local writer appended without the condition | **Closed**, stop 1: under the day file's lock, five tries | — | — | — |
| G16 | Append-only is not enforced by the store | **Open**, in part. Since stop 5a (live 21 Nov) a record's upload is create-only and every byte at the writer's boundaries is hashed against the seal. A record has one line whatever day it is saved again, and a day file's rows are trusted only as the writer writes them, a damaged file set aside, never edited (§5.4). A day file is still rewritten by each append, and nothing is enforced across two writer processes | — | High | Signed index lines, with a daily timestamp over them; and the archive's access control |
| G17 | The timestamp is not daily, and real-record coverage cannot be shown from the vectors | **Open**: timestamps on 14 Oct and at each go-live (§7.1) | c05 | High | The daily timestamp; then one real day file at a listed version among the vectors |
| G18 | A checker without the profiles had no defined behaviour | **Closed**: Q1 decided 9 Nov, built in stop 2 (§1.3, §6.5) | none (§8.5) | Medium | `expectedCoreOnly` in the vectors |
| G19 | `sessionId` uniqueness was checked nowhere | **Resolved by decision**, stop 5a (17 Nov; live 21 Nov): a `sessionId` names a run, a record's identity is its seal, `canonical` as it holds (§2.6) | — | — | — |
| G20 | No license is in any file | **Decided**, 18 Nov, the holder confirmed 22 Nov: the text CC BY 4.0, the vectors CC0 1.0, the checker's code Apache 2.0, the outside checkers' package's pages and witness policy CC BY 4.0 and its runner Apache 2.0, not the archive's records (§10). **The files are added in stop 5b** (`c9367b06`, the builder's branch), each covering only what is the lab's | — | High, before anything is public | Take them live with stop 5b |
| G21 | The map excerpt is the lab's word | **Open**, in part. Corrected 21 Nov from the builder's status: the whole map is already published with each deploy, at `/verify/commits.json`, and each release names its map's digest. Annex A.3 says how anyone with a clone checks an entry. What the map says is still the lab's word | — | Low | Nothing more now; a map signed with the lines, when lines are signed (G16) |
| G22 | The expected results were the reference's | **Closed for the sitting's vectors**, made from each rule; the first folder's stay the reference's of `cc62aa7e`, held by the gate | s01 to s51 | — | — |
| G23 | No general provenance link | **Closed**, stop 4 (14 and 15 Nov): §2.5, check 8, format 0.3 | s19 to s46, s49, s59 to s72, s105 | — | — |
| G24 | The checksum list could not name a path with a line break or a backslash | **Closed**, stop 1: the generator refuses such a path | — | — | — |
| G25 | The core's rendered sentences named a debate's things | **Closed**, in part, stop 2: the profile renders its own. The standing limit "that the auditor was right" is still rendered for every record not checked by the core alone by design, an unregistered type's included | — | Low | Render it from the profile, only where the profile has an auditor |
| G26 | The checksum list's order, repeats and final LF were not checked | **Closed**, stop 1 | s05 to s07 | — | — |
| G27 | Check 6 takes one fact from `bundle.json` | **Decided: removed at 0.3.0** (the owner, 18 Nov). The rule is §6.4 check 6 step 5, with the new code `resolution_not_covered`, the held derivations tried over the compared members (22 Nov). **Built in stop 5b** as checker 0.7.0 (`fff1d369`, not live); the live 0.6.0 still names the claim (Annex A.3a) | s52 to s57 | High, until 0.7.0 is live | Take 0.7.0 live with stop 5b |
| G28 | Impossible dates passed | **Closed**, stop 1. **Made strict on 22 Nov:** the whole timestamp in the line schema's form as well (§5.1). **Built in checker 0.7.0** (`7ca6ca69`, the builder's branch, not live); the live 0.6.0 reads the first nineteen characters alone | s03, s04, s88 to s90 | Medium, until 0.7.0 is live | Take 0.7.0 live |
| G29 | A key part that was not text became "undefined" | **Closed**, stop 1 | s01 | — | — |
| G30 | Valid JSON of the wrong shape | **Closed**, stop 1: each file's own code | s08 to s14 | — | — |
| G31 | Lookups saw inherited names | **Closed**, stop 1: own members only | none (§8.5) | Low | A vector |
| G32 | **New.** The checksum list is decoded with U+FFFD in place of bytes that are not UTF-8: the one file not read strictly (§6.2) [verify.js:138] | **Decided** (the owner, 18 Nov): refused, `checksums_unreadable` (§6.2). **Built in stop 5b** as checker 0.7.0, not live | s58; s97, a file whose name is not UTF-8 (22 Nov) | Low | — |
| G33 | **New.** Check 9 reports its first problem in ECMAScript's own-key order, which puts array-index names first (§6.4). A checker in a language whose maps keep only insertion order reports another code first where `assurance` holds such a name | **Decided** (the owner, 18 Nov): the order is the rule, as written | s77 | Medium | — |
| G34 | **New.** Rules with no vector (§8.5) | **The first group made in stop 5b**, s52 to s85, before the outside checkers (the owner, 18 Nov). **Those owed from the outside checks made on 22 Nov**, s88 to s105, in checker 0.7.0 (`7ca6ca69` to `db1b9121`, not live). The second group, three rules, before 1.0; and six places untested, with vectors for the next package (§8.5) | s52 to s105 | Medium, the second group, before 1.0 | The second group's vectors, and the next package's |
| G35 | **New, 22 Nov.** Format 0.3 has no frozen derivation: the debate profile 0.2.0 derives formats 0.2 and 0.3, and only its 0.2 derivation is held frozen, so step 7 applies to format 0.2 alone (check 6, step 7) | **Open**, by decision. The rule for the profile's next version, in the builder's words: "a profile's release freezes its derivation for every format it derives, and step 7 applies to the bundle's own format wherever a frozen derivation for it is held" (the builder and the design session, 22 Nov). No bundle is in that state while the profile is 0.2.0 | none can exist yet | Low | Freeze 0.2.0's format 0.3 derivation when the profile next moves, with its vector |
| G36 | **New, 22 Nov.** The commit-to-snapshot map is parsed with ECMAScript's `JSON.parse`, less strictly than §2.1 reads a bundle's files: a repeated member keeps its last value, and bytes that are not UTF-8 are decoded with U+FFFD (Annex A.3) [resolve.js:47-50] | **Open.** The map is the checker's own material, and the vectors' map has neither | none | Low | Read it as strictly as §2.1, at the next checker change that touches the map |

### The builder's implementation status, per gap (21 Nov)

Sent by the builder on 21 Nov 2026: `assurance/IMPLEMENTATION-STATUS-2026-11-21.md` on the builder's branch, at `9680fd70`. Each row was read at the code live since that day (`5d98fad8`; deploy `00e8b65a`; `aeiiea-verify` 0.6.0), and each is copied here as sent, beside the spec's reading above, never changing it. Its paths are the repository's, its line numbers at `5d98fad8`. G3 and G27 have their dated notes here, as stop 3's outside read asked (S3-03). The builder dates the rows stop 5b changes (G27, G32, G33's vector, G34) again at 5b's candidate.

**Where the two readings differed:** G21 alone. The spec's reading had the whole map still to be published; the builder's has it published with each deploy, at `/verify/commits.json`. The spec's row and Annex A.3 now say so (the design session, 21 Nov, design branch `ffecd8fb`). **Still open for stop 5b:** G27, G32, G33's vector and G34's first group.

| # | The builder's implementation status (21 Nov 2026, at `5d98fad8`) |
|---|---|
| G1 | **Closed, as built.** Each registered kind pins its own envelope and line schemas per schema version by digest (`shared/assurance/kinds.js`, `schemaVersions` per row; the debate's 1.3.0 and 1.4.0 pairs at lines 66-68 and 71-73); a version a kind has not listed is refused, `schema_version_unlisted` (`verify.js:385`). |
| G2 | **Closed, as built.** Each row names its own run types (`kinds.js`: the debate's `runtime`, `calibration`, `canonical` at line 62; `capture` at 84; `reading` at 101); `isRunType` and `runTypesOf` read them (lines 149 to 154). |
| G3 | **Built as decided; no held derivation has excused a difference yet.** Schemas are read by the record's own version; check 6 holds `bundle.json` to its own format, and where today's profile derives a member otherwise it tries the derivations the profile was released with, pinned in `shared/assurance/profiles/frozen/` (0.1.0 and 0.2.0), excusing a difference only where one reproduces the bundle exactly, said in the result's history (`verify.js:298-317`). The profile is still 0.2.0, so the held path has not yet been taken by any stored bundle. Tests: `shared/assurance/test/frozen-derivations.test.js`. |
| G4 | **Built and live since 21 Nov.** The harness seals new debates at 1.4.0, declaring contract 0.3.0 (`symposium/src/server/orchestrator.js:917-918`; `instrument-version.js:160`), live from deploy `00e8b65a`; the three other kinds declare it from their first record (not live). Check 8 reads a record's declared contract version (`verify.js:77`, `438`). The 5,016 stored debates are 1.3.0 and declare none; no 1.4.0 debate has been made in the archive yet (first light comes after stop 5b's two outside checkers, the owner's word of 21 Nov). |
| G5 | **Closed, as built.** One registry, `shared/assurance/kinds.js`, read by the writer's layout (`shared/storage/layout.js:16`), the exporter, the checker and the Explorer; `shared/assurance/test/kinds.test.js` holds every copy to it. |
| G6 | **Closed, as built.** Each row's `slugFrom` (`kinds.js`: the debate's `metadata.topic` at line 61, a capture's publisher label at 83, null for a reading at 100). |
| G7 | **Closed, as built.** A carried index file whose name is not the line's own day fails, `index_line_misfiled` (`verify.js:172`). The custody file's `index.path` is reported, not checked, as decided. |
| G8 | **Open, as the spec reads it.** The writer makes every key relative since stop 5a, the store's prefix at its edge only (`symposium/src/server/storage/s3.js:9-11`); check 5 still adds the bundle's own custody `keyPrefix` before comparing the key (`verify.js:199-203`). Nothing changed here at stop 5a's go-live. |
| G9 | **Unchanged.** The debate profile recomputes `conditionHash` as SHA-256 over ECMAScript's `JSON.stringify` of the conditions block without it (`shared/assurance/profiles/symposium-session-assurance.js:99-107`). |
| G10 | **Closed, as built.** Every JSON file a bundle carries is read strictly (`shared/assurance/lib/json.js`; `kernel.js:59`, `78`), refusing a bad character or a repeated name. |
| G11 | **Closed, as built.** `generatedAt` is held to the ECMAScript date-time format naming a real day and time (`verify.js:255`; `lib/datetime.js:20-25`), never to what an engine's parser makes of a string. |
| G12 | **Stands, documents.** `assurance/PORTABLE_BUNDLE_V0_1.md` is unchanged; the code follows the spec's text. |
| G13 | **Open.** No dated correction note stands beside any fixture README at `5d98fad8` (`assurance/fixtures/*/README.md`, five of them); none has been asked for on the owner's word. |
| G14 | **Closed.** `symposium/docs/corpus/ARTIFACT_CONTRACT.md` carries its dated amendments: 10 Nov (line 55), 14 Nov (60), 18 Nov (5, 42, 80, 137), and two said exactly, 19 Nov (231) and 20 Nov (48). |
| G15 | **Closed, as built.** The local writer appends under the day file's lock (`<day file>.lock`, made with `O_EXCL`), a fixed number of tries, then a refusal, never an append without the lock (`symposium/src/server/storage/local.js:10-26`). |
| G16 | **Open, in part; live since 21 Nov.** A record's upload is create-only, `If-None-Match: *`, with its SHA-256 sent (`s3.js:164-177`); a day file is appended by a conditional write of the whole file (`If-Match` on its ETag, or `If-None-Match: *` for a new one, `s3.js:144`), so it is still rewritten by each append; a line is filed once per record (the writer's admission, `symposium/src/server/storage/admit.js`, `held.js`). The store itself enforces no append-only rule. |
| G17 | **Open.** Five closing timestamps, one at each go-live, all DigiCert, all over the same inventory, stop 1's of 2 Nov (`sha256:d1d424a4…`, 85 day files): 2, 10, 13, 16 and 21 Nov (`assurance/witness/closings/`); receipts over three inventories in all (`assurance/witness/receipts/`). None is daily. |
| G18 | **Closed, as built.** A checker running the core alone compares every member of `bundle.json` but those only a profile derives, and names them as not recomputed (`verify.js:232-244`, `295-296`). |
| G19 | **Resolved by decision; no code checks uniqueness.** A record is named by its seal from 1.4.0: the debate row's `sealedKeys` (`kinds.js:76`) makes its key from its own bytes and sealed time, and check 5 rebuilds it; nothing anywhere checks `sessionId` unique, as decided (§2.6). |
| G20 | **Not in.** No licence file for the spec's text, the vectors or the checker's code at `5d98fad8`; the repository's licence files are fonts' and vendored code's only. |
| G21 | **Open, in part: the whole map is published with each deploy.** The live site serves the commit-to-snapshot map its deploy carries, byte for byte, at `/verify/commits.json` (`explorer/src/routes/verify.js:10`, `161-166`; a branch run answers 404); each release in the list names its map's digest (`shared/assurance/releases.json`: 0.3.0 to 0.6.0, 0.6.0's `sha256:0303fba1…`); a bundle carries an excerpt (Annex A.3). What the map says is still the lab's word. |
| G22 | **Closed for the sitting's vectors.** `assurance/fixtures/conformance-sitting/vectors.json`: 50 bundle cases and 1 coverage case (s01 to s51), each made from its rule by `make.js` and held by the gate; the first folder's stay the reference's. |
| G23 | **Closed, as built.** A record's own links and check 8 (`verify.js:420-440`, `checkReferences` at 498); bundle format 0.3 carries what they name, or `notCarried` with its reason (lines 464-468). |
| G24 | **Closed, as built.** The bundle generator refuses a filename with a line break or other control character (`shared/assurance/bundle.js:82`). |
| G25 | **Closed, in part, as the spec reads it.** The standing limit "that the auditor was right, or that anything the record says is true" is still rendered for every record not checked by the core alone by design (`verify.js:627`); a kind checked by the core alone by design gets its own sentence (lines 624-626). |
| G26 | **Closed, as built.** The checksum list must end with a line break, and be sorted by path with no repeats (`shared/assurance/lib/hash.js:44`, `50`). |
| G27 | **Open until stop 5b, as decided.** Check 6 still takes one fact from `bundle.json` where the commit isn't covered, and names it (`verify.js:321-349`, the claim `stated: { by: 'bundle.json', checked: false }`; Annex A.3a). `resolution_not_covered` is not in the code yet. Removed in stop 5b with G32, a vector each way. |
| G28 | **Closed, as built.** Impossible dates fail: a real day and time is required (`lib/datetime.js:20-25`). |
| G29 | **Closed, as built.** A key part that is not text is null, never the text "undefined" (`kernel.js:89-90`, `141`). |
| G30 | **Closed, as built.** Valid JSON of the wrong shape is refused by each file's own code (`lib/json.js`; `bundle.js:33`; `kernel.js:58`, `78`). |
| G31 | **Closed, as built.** Lookups read own members only (`lib/compare.js:13`, `getPath` at 53; `kinds.js:143`). |
| G32 | **Open until stop 5b, as decided.** The checksum list is still decoded as UTF-8 with replacement, not strictly (`verify.js:138`, `sums.toString('utf8')`); `checksums_unreadable` is said today only for an absent list, an unparseable one, or one naming itself (lines 135-142). Refused in stop 5b. |
| G33 | **As the spec reads it: the order is the rule.** Check 9 walks the `assurance` flags in ECMAScript's own-key order (`verify.js:553`, `Object.entries(flags)`), so a name that reads as an array index comes first, and reports its first problem (line 562). No vector yet: stop 5b's first group. |
| G34 | **Open: no vector yet for any rule of §8.5** at `5d98fad8`. Stop 5b's first group, made by the builder before the two outside checkers: G27 three ways, G32, G33 and the UTF-16 path sort among them. |

---

## Open questions

All four are decided. The owner's answers of 18 Nov are on the design branch, `3aaf22a6`, `30-answers-to-stage-notes.md`; the review session agreed with each.

- **Q1. A core-only conformance class.** **Decided** by the design session on 9 Nov and built in stop 2: §1.3 and §6.5.
- **Q2. `bundle.json` stays part of the contract for 0.3.0** (the owner, 18 Nov): "The checker never believes anything in it: it rebuilds it and catches an edited one." **G27 is removed at this version** (§6.4, check 6, step 5; Annex A.3a), built in stop 5b.
- **Q3. No third origin class in 0.3.0** (the owner, 18 Nov): the rule of §2.8 stands.
- **Q4. The first group of §8.5's vectors is made by the builder before the outside checkers** (the owner, 18 Nov). G32, G33 and the UTF-16 sort are each written as a rule, with a vector.

As this draft first put them, with its recommendations:
- **Q2. Is `bundle.json` part of the contract, or a convenience?** Still open. Since stop 3, check 6 holds `bundle.json` to its own format, and a core-only checker compares every member no profile derives. Two answers:
  - **Part of the contract** (as built): every conforming checker reproduces §6.3, and an edited summary is caught wherever it is read. The cost is that a full checker must reproduce the debate's resolution to derive its members.
  - **A convenience:** check 6 becomes the reference's own, and the contract shrinks to the record, the line, the schemas and the links.

  **Recommended:** keep it part of the contract for 0.3.0, since the outside checkers are written against check 6 as it stands. Decide G27 with it **before the draft goes to the outside checkers**: either keep the named claim as it is (A.3a), or remove it at this version. Removing it would compare every member that does not rest on the resolution and report the rest `not_checked` with a new code. No verdict would move: the `source` check is already `unresolved` there.
- **Q3. The origin class of a derived record** (Atlas/Agora's question of 23 Oct). Is a third class worth a contract change, or does the rule of §2.8 stand (*synthetic*, with how the record was made in its body)? **Recommended:** the rule stands for 0.3.0. No kind that would use a third class is live, and a class added later is a new contract version beside this one, every record kept reading its own way.
- **Q4. The vectors of §8.5:** made by the builder before the outside checkers are written, or by the outside checkers' disagreements after. **Recommended:** before, at least the first group, so the outside checkers agree or disagree on the rules most likely to split two languages.

---

*Draft 0.3 begun 2026-11-18 from the code at `b72fc655`, beside draft 0.2, which is kept as written; the owner's answers of the same day written in. Stop 5a's decisions folded in on 21 Nov, its citations moved to the live `5d98fad8`; the builder's implementation status per gap the same day. Stop 5b built on 22 Nov: step 5's held derivations, §8.2's vectors to s87 and §10's licences written in. The outside checks of 22 Nov: ChatGPT and Kimi each agreeing on all 211 cases; their findings and the review session's, one round of words, written in the same day. The builder's vectors and changes of §8.5 made the same day (s88 to s105), the package built again from `5a4d32cf`, and all five checkers agreeing on its 231 cases; the words held back until both reports, a second round, written in the same day. Next: the sitting that takes 0.7.0 live.*
