# Reporting a problem privately

If you find a security problem in this repository, please report it privately, not in a public issue.

**How:** on this repository's page, open the **Security** tab and choose **Report a vulnerability**. Only the maintainer sees the report. GitHub's guide: https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability

**What counts, for example:**

- the checker says `pass` for a record or bundle that the contract says must not pass, or the reverse;
- a case's expected answer disagrees with the contract's text;
- the checker can be made to read outside the folder it was given, to reach the network, or to run code it was handed;
- `verify.wasm` doesn't rebuild to the fingerprint this release gives;
- something in this repository that looks like a secret, a private address or personal information.

**What happens next.** This is a small lab, run by one person, so the answer may take some days. A confirmed problem is fixed at the source and published as a new release, and the release's notes say what was wrong and who found it, if you want to be named.

**Not in scope here:** the website https://explorer.aeiiea.io and the lab's other systems. Those aren't in this repository. Report a problem with them the same way, and say so.

A disagreement about what the contract *should* say is welcome too, and needs no privacy: open an ordinary issue.
