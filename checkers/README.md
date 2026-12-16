# Five checkers written from the case package

Each of these programs is given one case from the case package and answers it the way the record contract 0.3.0 says a checker must. Each was written by an AI model from the published package, not from the lab's code, and each agrees with the lab's checker on all 231 cases. None of them is the lab's checker: that is `shared/assurance/`, and it is what `check.sh` runs. These five answer the package's cases through the runner's interface, a case file in and one JSON object out; to check a record from the site, use the lab's checker, as the README's "Check a live record" shows.

| Folder | Language | Written by | How |
|---|---|---|---|
| [`outside/chatgpt-python/`](outside/chatgpt-python/) | Python | **ChatGPT** (OpenAI), outside the lab | Given only the case package, never the lab's repository |
| [`outside/kimi-go/`](outside/kimi-go/) | Go | **Kimi** (Moonshot AI), outside the lab | Given only the case package, never the lab's repository |
| [`rust/`](rust/) | Rust | The lab's review session | Shown only the package, but the same model family as the lab's builder, and it had seen the package's first build |
| [`go/`](go/) | Go | The lab's review session | The same |
| [`python/`](python/) | Python | The lab's review session | The same |

So two were written outside the lab and three by the lab's own review session. They are not five independent readings.

**History.** The two outside checkers each agreed with the lab on every case of the package's first build (211 cases). The contract's text was then made clearer where readers had found it unclear, 20 cases were added, and each checker was brought to the clearer text. The review session's three went through the same two rounds. On this package (`d2149e577e64d17506ef4eee898397b9af62b2a3beb47b529cd4303e01de7194`) each of the five agrees on all 231. For all five, the 20 newer cases show that the text and the cases fit each other, not a fresh reading.

**Run them:** `sh run-checkers.sh`, from the repository's folder. It builds each one whose toolchain you have, if new enough for it (the lowest are on each page), runs every case through the package's own runner, and says which it skipped and why. It fetches nothing, and leaves nothing behind.

**What every one of them needs:** OpenSSL 3. None checks a timestamp by itself: each calls `openssl` to check the witness's timestamp tokens, as the lab's checker does.

**Their bytes are as written.** Each file is byte for byte the one that was run; `MANIFEST.json` gives every file's SHA-256. Where a scanner flags a line holding the opening words of a certificate block, that line is text the checker searches a trust file for; no checker here holds a key.

**Licence:** Apache 2.0, every checker here, by the owner's decision of 16 Dec 2026, to the extent of the rights AEIIEA holds in them. The text is [`assurance/licences/Apache-2.0.txt`](../assurance/licences/Apache-2.0.txt).
