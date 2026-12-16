# The review session's checker (Rust)

Written by the lab's **review session**, shown only the case package, in Rust. It is the same model family as the lab's builder, and it had seen the package's first build. Run by the lab on this package: all 231 cases agree; its own tests: `cargo test --release --offline`.

- **Needs:** Rust, with cargo 1.78 or later, the lowest that reads this `Cargo.lock` (version 4; tried 16 Dec 2026: 1.77 cannot, 1.78 builds it and agrees on all 231; built here with 1.97). No dependencies: `Cargo.lock` lists only itself. OpenSSL 3 and `tar` at run time. With an older cargo, `run-checkers.sh` skips it and says why.
- **The contract's nine published schemas** are built in, from `schemas/`; they are byte for byte the ones in `../go/checker/published/` and in the case package.
- **Run:** `sh run-checkers.sh` from the repository's folder builds it with `--offline` in a temporary folder. Building here leaves `target/`, which `.gitignore` covers.
- **Licence:** Apache 2.0 (`Cargo.toml` says so; the owner's decision of 16 Dec 2026). See [`../README.md`](../README.md).
