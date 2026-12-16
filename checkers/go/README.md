# The review session's checker (Go)

Written by the lab's **review session**, shown only the case package, in Go. It is the same model family as the lab's builder, and it had seen the package's first build. Run by the lab on this package: all 231 cases agree; its own tests: `go test ./...` in `checker/`.

- **Needs:** Go 1.24 or later, as its `go.mod` says (tried 16 Dec 2026: 1.22 and 1.23 refuse it); the standard library only, nothing to fetch; OpenSSL 3. With an older Go, `run-checkers.sh` skips it and says why.
- **Build with Go 1.27.5 or later** for anything beyond this check: the Go team's scanner (`govulncheck`) reports GO-2026-7038 in the standard library below it, and nothing at 1.27.5 (checked 16 Dec 2026).
- **`build.sh`** is as the review session wrote it; it sets `GOFLAGS=-mod=mod`, which can let Go rewrite `go.mod`. `run-checkers.sh` builds with Go's read-only default instead (`-mod=readonly`), with nothing fetched, in a temporary folder.
- **The contract's nine published schemas** are built in, from `checker/published/`; they are byte for byte the ones in `../rust/schemas/` and in the case package.
- **Licence:** Apache 2.0, by the owner's decision of 16 Dec 2026 (the source states none itself). See [`../README.md`](../README.md).
