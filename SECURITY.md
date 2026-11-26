# Security policy

agentlock is a security tool, so reports are very welcome. Please report
vulnerabilities **privately** through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
on this repository rather than in a public issue.

Please include:

- the affected version or commit,
- a description of the issue and its impact,
- a proof of concept or failing test, if you have one.

## Scope

In scope: anything that lets an attacker break a guarantee listed in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), such as forging, reading,
modifying or replaying a message, escalating `data` to `instruction`, or
evading required audit. Panics or unbounded resource use on untrusted input
are also in scope.

Out of scope: the documented non-goals in the threat model (for example, a
compromised authorised sender, or metadata visibility).

## Status

agentlock is pre-1.0 and **has not been externally audited**.
