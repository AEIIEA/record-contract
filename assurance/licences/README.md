# The licence texts, as their licensors publish them

**Why here.** The owner's decisions of 22 Oct 2026, confirmed 18 Nov (the spec's §10; stop 5b, unit 4):
- the contract's text is licensed under CC BY 4.0;
- the conformance vectors are dedicated to the public domain under CC0 1.0;
- the checker's code is licensed under the Apache License 2.0.

Each licence covers only what is the lab's (the design session's answer 5, 21 Nov). What each one covers,
and what it doesn't, is said beside it, in a `LICENSE-SCOPE.md`. The licensor is DeMar Pitman (AEIIEA), as
the contract's §10 names it (the owner, 22 Nov, via the design session; for now).

**How they were taken.** Each file here is its licensor's own text, byte for byte, never edited. The three
licences were downloaded on 21 Nov 2026 from their publishers. The Go licence is the one in the Go 1.27.3
distribution that built the witness reader. `shared/assurance/test/licences.test.js` holds each to its
SHA-256 below, and holds every copy elsewhere in the repository to the same bytes.

| File | Licence | From | Bytes | SHA-256 |
|---|---|---|---|---|
| `CC-BY-4.0.txt` | Creative Commons Attribution 4.0 International | `https://creativecommons.org/licenses/by/4.0/legalcode.txt` | 18,657 | `9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411` |
| `CC0-1.0.txt` | Creative Commons CC0 1.0 Universal | `https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt` | 7,048 | `a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499` |
| `Apache-2.0.txt` | Apache License, Version 2.0 | `https://www.apache.org/licenses/LICENSE-2.0.txt` | 11,358 | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `Go-LICENSE.txt` | the Go project's BSD-style licence | `LICENSE` at the root of the Go 1.27.3 distribution (`golang.org/toolchain@v0.0.1-go1.27.3`) | 1,453 | `911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad` |

**Where each is used:**
- **Apache 2.0:** `shared/assurance/LICENSE`, the checker's code. Its scope is in
  `shared/assurance/LICENSE-SCOPE.md`.
- **CC0 1.0:** `LICENSE` in each vector folder, `assurance/fixtures/conformance-v0.1/` and
  `assurance/fixtures/conformance-sitting/`. Each folder's scope is in its own `LICENSE-SCOPE.md`.
- **Go's licence:** `shared/assurance/witness/native/LICENSE-go.txt`, beside the Go distribution's
  `wasm_exec.js` and the compiled `verify.wasm`.
- **CC BY 4.0:** the contract's text is on the spec session's branch, which places its licence there. Here
  it goes into the package for the two outside checkers, beside the spec's text (stop 5b, unit 3). It
  also covers the witness policy, `assurance/witness/policy/digicert.json`, and the package's own pages
  (the owner, 22 Nov, via the design session).
- **Apache 2.0, again:** the package's runner, `runner/run.py`, as code (the same day).

**What none of them covers.** The archive's records. How the records themselves are licensed is a separate
decision, not yet made (the owner, 18 Nov).
