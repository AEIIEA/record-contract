# What `LICENSE` covers here

**The licensor.** DeMar Pitman (AEIIEA), as the contract's §10 names the licensor (the owner, 22 Nov, via
the design session; for now). Copyright 2026 DeMar Pitman (AEIIEA).

**The licence.** The checker's code, everything under `shared/assurance/` that the lab wrote, is licensed
under the Apache License, Version 2.0, in `LICENSE` beside this file (the owner's decision of 22 Oct 2026,
confirmed 18 Nov; the spec's §10, G20). `LICENSE` is the Apache Software Foundation's own text, unchanged.
The lab's own files are the checker, its library, profiles, schemas, history, browser build, tools and
tests, and the test fixtures the tests made, such as the certificates named "never trusted".

**Not the lab's, and not under it:**
- **`witness/native/go/vendor/github.com/digitorus/pkcs7/`**: a Go module, under its own licence (MIT),
  in that folder's `LICENSE`.
- **`witness/native/go/vendor/github.com/digitorus/timestamp/`**: a Go module, under its own licence
  (BSD 2-Clause), in that folder's `LICENSE`.
- **`witness/native/wasm_exec.js`**: the Go 1.27.3 distribution's, carried unchanged, under the Go
  project's licence, in `witness/native/LICENSE-go.txt`.
- **`witness/native/verify.wasm`**: compiled from the lab's reader with the two modules above and Go's
  standard library and runtime. The lab's part is under `LICENSE`; each other part stays under its own
  licence, named above.

Where each licence text came from, and its digest: `assurance/licences/README.md`.
