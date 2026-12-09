# The AEIIEA record contract 0.3.0: a conformance package for an independent checker

This package is what the contract's §8.1 says to hand over, and a little more to make the run easy:
- **the contract's text**, `assurance/CONTRACT_SPEC_V0_3.md` (draft 0.3, at the commit `SOURCES.json` names);
- **the folder `assurance/fixtures/`**, which holds every conformance vector and every fixture file the
  vectors name;
- **the folder `shared/assurance/schemas/published/`**, the published schemas;
- **added for the run:**
  - `cases.json`: every case §8.3 asks for, each with the result the contract gives it;
  - `runner/run.py`: a runner that asks your checker each case and tabulates where it agrees;
  - `assurance/witness/policy/digicert.json`: the policy the witness vectors were checked under.

Nothing else is needed: no code of the lab's, no network, no account.

**Four files here are the lab's own, and are not to be opened.** They came with the folders §8.1 hands
over, and they are not part of the exercise:
- `assurance/fixtures/conformance-sitting/make.js`, the code that made the second folder's bundles with
  the lab's generator;
- `assurance/fixtures/historical/vendor-exit-0.2.sh` and `assurance/fixtures/proving-ground/vendor-exit.sh`,
  the lab's vendor-exit runs, which check a bundle with a pinned copy of the lab's own checker;
- `assurance/fixtures/proving-ground/verify-output.json`, one result of the lab's own checker.

Write your checker from the text and the vectors without them. If you opened one, say so in your report.

## What you are asked to do

1. **Write a checker for the contract,** from its text and these files alone.
   - Use a language other than JavaScript.
   - Do not look for, or read, any other implementation of the contract.
   - Where the text points at a line of the reference's code (`[verify.js:120-151]` and the like), the
     sentence beside it is the rule. That code is not part of this package.
2. **Follow §8.3,** the procedure a stranger runs. Steps 1 (the checksums), 8 (`VERIFY.md` by hand) and 9
   (the report) are yours. The runner does steps 3 to 7, once your checker answers the interface in
   `INTERFACE.md`.
3. **Run the runner from this folder:** `python3 runner/run.py --checker "<your command>"`. It needs no
   network and nothing but Python 3's standard library. It prints a table and writes `report.json`.
4. **Send back:**
   - `report.json`;
   - your checker's source;
   - its language, and your model family;
   - the report §8.3 step 9 asks for: for every disagreement, the section you followed; and every place
     where the text was unclear, ambiguous or silent.

A disagreement is the point of the exercise, not a failure. It is settled by fixing whichever is wrong:
your checker, the lab's, or a sentence of the text. A vector is never edited to agree (§1.4).

## The vectors, at their newest results

The text's §8.2 lists both folders' vectors. The second folder holds s01 to s105. Of those, s52 to s105 were
made in the lab's stop 5b:
- s52 to s85, from the rules §8.5 lists for its first group;
- s86 and s87, kept from the lab's fuzz test: changed, but still consistent and valid, so each passes;
- s88 to s105, after the first outside checkers (22 Nov), from the rules §8.5 lists as decided then:
  - a timestamp malformed after its seconds (s88 to s90);
  - a walk input that is not there (s91 to s94);
  - a digest given in place of a request, and the signer's path from both sources (s95, s96);
  - a file name that is not UTF-8 (s97);
  - one vector for each code no case had expected (s98 to s104);
  - `relations: null` held as malformed (s105).

  The second folder now holds witness vectors too (s95, s96).

Each names its gap (`decided`) and its rule (`rule`) in `vectors.json`. Where a decision changed a result,
a newer vector supersedes the older one, and the older stays as the record (§8.2, "Supersession"): s52 to
s55, for example, supersede the no-map results of p14, p11, p13 and p15, as §6.4, check 6, step 5 says.
`cases.json` carries every case at its newest result.

## What agreement is

The rule is §8.2's, and each `vectors.json`'s `agreement`.
- **A bundle case agrees** when the verdict and, for every check in order, its `id`, `status` and `code` are
  equal. Reason sentences are never compared.
- **A refusal case** agrees on the verdict `refused`, with no checks.
- **A coverage case** agrees on its outcome, its code and every step's status, and on its path where one is
  expected.
- **A witness case** agrees on its outcome and on every field its expected result lists, except the two
  written as sentences (`leftOut`, `note`). The runner shows those and does not compare them. OpenSSL's
  words are never compared.
- **A filename case** agrees on every field, or on a refusal.

## What is in the package

| Path | What it is |
|---|---|
| `assurance/CONTRACT_SPEC_V0_3.md` | the contract's text |
| `INTERFACE.md` | how the runner calls a checker, and what it reads back |
| `cases.json` | every case, its inputs, and its expected result |
| `runner/run.py` | the runner |
| `assurance/fixtures/` | the vectors and the fixtures (§8.1's table) |
| `shared/assurance/schemas/published/` | every published schema, each named by its SHA-256 |
| `assurance/witness/policy/digicert.json` | the witness vectors' policy |
| `LICENSES/` | the licences, and what each covers |
| `NOT-OURS.md` | each file here that is not the lab's, and why it may be handed over |
| `SOURCES.json` | where the parts came from, with digests |
| `MANIFEST.sha256` | the SHA-256 of every other file here: `sha256sum -c MANIFEST.sha256` |

Keep every byte, and keep the paths: every path in `vectors.json` and `cases.json` is relative to this
folder. Some files end their lines with CR LF on purpose (§8.1).
