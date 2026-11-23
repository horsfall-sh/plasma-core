# Security policy

## Reporting a vulnerability

Please report security problems privately, through GitHub's private vulnerability reporting:
open the repository's **Security** tab and click **Report a vulnerability**.

Do not open a public issue, pull request or discussion for a security problem.

A useful report includes:

- what is affected: the crate or binary (`plasma-core-core`, `plasma-core-sidecar`, `plasma-core-crypto`, ...)
  and the version or commit;
- what an attacker can do, and which actor they are in
  [`docs/security-model.md`](docs/security-model.md) (for example the bus operator, a network
  attacker, or another agent);
- steps or a test case that reproduce it, and the configuration used;
- whether you believe it is already known or public.

## What to expect

We aim to acknowledge a report within 7 days. This is a small project with no bug bounty.

Disclosure is coordinated: we will work with you on a fix and a publication date before
details are made public. We credit reporters who wish to be credited.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x, latest release only | yes |
| anything older | no |

## Status

plasma-core is early (v0.1.0) and has had no independent security audit. What it is designed
to protect, and what it leaves to the deployment, is described in
[`docs/security-model.md`](docs/security-model.md) and
[`spec/threat-model.md`](spec/threat-model.md).
