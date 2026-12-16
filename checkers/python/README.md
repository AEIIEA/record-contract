# The review session's checker (Python)

Written by the lab's **review session**, shown only the case package, in Python. It is the same model family as the lab's builder, and it had seen the package's first build. Run by the lab on this package: all 231 cases agree.

- **Needs:** Python 3.8 or later (tried 16 Dec 2026: 3.8 agrees on all 231), standard library only; OpenSSL 3. It reads the contract's published schemas at run time: from `--schemas`, else `schemas/` beside it, else the package's own copy when run from the package's folder.
- **Run:** `sh run-checkers.sh` from the repository's folder.
- **Licence:** Apache 2.0, by the owner's decision of 16 Dec 2026 (the source states none itself). See [`../README.md`](../README.md).
