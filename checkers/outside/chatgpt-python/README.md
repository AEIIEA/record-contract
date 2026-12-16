# ChatGPT's checker (Python)

Written by **ChatGPT** (OpenAI), outside the lab, given only the case package, never the lab's repository. Brought to the clearer text in the package's second round, and run by the lab on this package: all 231 cases agree.

- **Needs:** Python 3.9 or later (it uses `str.removeprefix` and `removesuffix`; tried 16 Dec 2026: 3.9 agrees on all 231, 3.8 does not), standard library only; OpenSSL 3. With an older Python, `run-checkers.sh` skips it and says why.
- **Run** (from the unpacked package's folder): `python3 -I runner/run.py --checker "python3 -I <this folder>/chatgpt-checker-updated-2026-11-22.py"`, or `sh run-checkers.sh` from the repository's folder.
- **Licence:** Apache 2.0 (the file says so itself, `SPDX-License-Identifier: Apache-2.0`; the owner's decision of 16 Dec 2026). See [`../../README.md`](../../README.md).
