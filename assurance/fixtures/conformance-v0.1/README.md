# Conformance vectors for the AEIIEA record contract

**Status:** the vectors of `assurance/CONTRACT_SPEC_V0_1.md`, drafts 0.1 and 0.2 (2026-10-22). Each entry in `vectors.json` says which draft added it (`since`). No vector of draft 0.1 was changed by draft 0.2; the folder keeps its name until the spec is published. **License:** CC0 1.0 (public domain dedication), the owner's provisional decision of 22 Oct 2026; see the spec's §10. The DigiCert certificates inside the archive witness package are DigiCert's publications, carried as published.

**What this folder is for.** A stranger writes a verifier from the spec alone and runs it over these files. Where the stranger's results differ from `vectors.json`, the spec is wrong or the stranger's verifier is; either way the difference is a finding. The procedure is the spec's §8.3.

**What to hand over:** the spec and the whole of `assurance/fixtures/`, keeping the path `assurance/fixtures/…` (every path in `vectors.json` is relative to the folder that holds `assurance/`). The positive bundles sit beside this folder, in `../proving-ground/` and `../historical/`; the map the Symposium vectors are checked with is `../historical/commits-excerpt.json`.

## What is here

| Path | What it is |
|---|---|
| `vectors.json` | every vector: its id, the section of the spec it tests, what was changed, the draft that added it, and the expected result. For a bundle: the verdict and, for each check in order, its id, status and code; the reference verifier's reason sentences beside them, for a human reader, never for comparison. For a timestamp case: the time it is checked as at (`attime`) and its outcome; OpenSSL's words only under `informative`, never compared. An entry with a `gap` member pins what the reference does today where that known gap may change it |
| `bundles/n01-…` to `bundles/n73-…` | the negative bundles: each one bundle folder with one change, described in `vectors.json` under `mutation` (n49 to n73 added in draft 0.2) |
| `bundles/p01-…` to `bundles/p09-…` | positive bundles that differ from a committed one in a way the spec allows: a declared key prefix, a free-text summary, a settled canonical run (draft 0.1); unusual numbers and characters in Symposium's `conditionHash`, a repeated member, an invalid UTF-8 byte, a counted fallback (draft 0.2) |
| `coverage/` | the record-to-inventory vectors (§7.6): a synthetic inventory, the day file it lists, that day file with one byte changed, and the reference record's line without its final LF. The first two are copied byte for byte from `shared/assurance/test/fixtures/witness-coverage/` |
| `witness/archive/` | the timestamp DigiCert issued on 2026-10-14 over the archive's inventory: the inventory, the request, the response, the response with its last byte changed, and the evidence package that also carries DigiCert's root and intermediate as published. Byte-for-byte copies of `assurance/witness/` files, the altered response apart |
| `witness/synthetic/` | DigiCert's timestamp of the same day over a one-line synthetic inventory, with the one day file it lists. Byte-for-byte copies of `assurance/witness/` files |
| `checksums.sha256` | the SHA-256 of every other file here, in `sha256sum`'s format: `sha256sum -c checksums.sha256` from this folder |
| `checksums-fixtures.sha256` | the SHA-256 of every file `vectors.json` names in `../proving-ground/` and `../historical/`: the passing bundles (every file of each), the fixture records and lines, and the map. `sha256sum -c checksums-fixtures.sha256` from this folder. Those two folders are never edited, so their check lives here |

## How the expected results were made

The negative and positive bundles were made by changing a committed fixture bundle as each `mutation` says, and, where it says so, regenerating `bundle.json` and `checksums.sha256` with the lab's own generator (`shared/assurance/bundle.js`) from the changed inputs. Every expected result is what the reference verifier (`shared/assurance/`, verifier 0.2.0, profile `symposium-session-assurance` 0.2.0) printed for that folder at commit `cc62aa7ea68a96a5108b0fecebc2ae4b805713c2`, with the map `assurance/fixtures/historical/commits-excerpt.json` given explicitly; where `expectedWithoutMap` is present, it is the result with no map. The coverage results are those of `shared/assurance/witness/coverage.js`; the witness results are OpenSSL 3.0.13's (`openssl ts -verify`) and the acceptance rule of the spec's §7.5.

Draft 0.2's vectors were made the same way, at the same commit. The G9 vectors (p04 to p06) carry numbers and characters written as raw JSON text; n72 and n73 carry the `conditionHash` that Python 3's `json.dumps(…, separators=(',', ':'))` gives, which the reference refuses. Every timestamp case is checked as at its own `attime`, so its expected outcome does not change with the calendar.

The expected results are the reference implementation's behaviour, defects included. They are not an independent judgement. The spec's known-gaps list names the places where the reference is lenient or Symposium-specific.

## Rules for this folder

Until the spec is published, a new draft adds vectors here and changes none that is here; it may correct this README and the descriptions in `vectors.json`, as draft 0.2 corrected three wrong section pointers. Once a version is published, its vectors are frozen: a correction is a new folder for a new version, and the published one stays as it was, so a verifier built against it can always be run against its own vectors.
