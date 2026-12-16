# Kimi's checker (Go)

Written by **Kimi** (Moonshot AI), outside the lab, given only the case package, never the lab's repository. Brought to the clearer text in the package's second round, and run by the lab on this package: all 231 cases agree.

- **Needs:** Go 1.19 or later, as its `go.mod` says (tried 16 Dec 2026: 1.19 builds it and agrees on all 231); the standard library only, nothing to fetch; OpenSSL 3. With an older Go, `run-checkers.sh` skips it and says why.
- **Build with Go 1.27.5 or later** for anything beyond this check: the Go team's scanner (`govulncheck`) reports GO-2026-7038 in the standard library below it, and nothing at 1.27.5 (checked 16 Dec 2026).
- **Run:** `sh run-checkers.sh` from the repository's folder builds it in a temporary folder with nothing fetched.
- **Licence:** Apache 2.0, by the owner's decision of 16 Dec 2026 (the source states none itself). See [`../../README.md`](../../README.md).
