# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | yes, in the latest 0.2.x release |
| 0.1.x   | no        |

Older versions receive no fixes.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Use GitHub's private vulnerability reporting instead: open the
[Security tab](https://github.com/j911si/local-privacy-gateway/security/advisories)
of this repository and choose "Report a vulnerability". A draft advisory keeps the
report private until a fix is released.

Useful in a report: affected version or commit, the component (`privacy_gateway`
core, `privacy_gateway_proxy`, vault, CLI), reproduction steps, and the impact you
see. Please use synthetic data only and never real personal data.

## Scope

A vulnerability is, for example:

- a value that a default rule describes and that still reaches the provider in clear text, unless
  the README lists the case as a known limit
- a real value in a log, a report or an error message
- a way to read the vault, the key or restored values without the rights the README assumes
- an input that makes detection run far longer than linear in its length
- a way around the auth token, the `Host` check or the check of private files

Not a vulnerability, but welcome as a normal issue: a format the rules do not cover yet, a false
positive, or one of the [known limits](README.md#known-limits).

## What the project does not promise

The gateway reduces what reaches a provider. It does not guarantee that a text is free of personal
data, and it has no certification. Whether your use meets a law or a contract is for you to assess.
The [security model](README.md#security-model-and-known-limits) says what is covered and what is not.

## Review history

Findings from past security reviews, including the ones still open, live in
[`docs/reviews/`](docs/reviews/).
