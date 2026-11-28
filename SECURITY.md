# Security policy

## Authorised use

`reconx` is an offensive reconnaissance tool. It sends DNS queries and HTTP
requests to the hosts you point it at, including brute-force lookups and
exposure probes.

Use it **only** against assets you own or have explicit written permission to
test — a bug-bounty program's published scope, a signed engagement, or your own
infrastructure. Respect each program's rules on rate limits, automated
scanning, and out-of-scope assets. The authors are not responsible for misuse
or for any damage caused by running this software.

Scope enforcement in `reconx` is a convenience, not an authorisation system:
it prevents accidental work outside a supplied list, but it cannot grant
permission you do not have.

## Reporting a vulnerability in reconx

If you find a security issue **in this project's code** (for example command
injection via a crafted URL, unsafe file writes, or credential leakage in
reports), please report it privately:

1. Open a [private security advisory](https://github.com/sudosheggs/recon-x/security/advisories/new)
   on GitHub. This is the preferred channel; if you cannot use it, contact the
   maintainer through the email listed on their GitHub profile.
2. Include the version, a minimal reproduction, and the impact you believe it
   has.
3. Do not open a public issue for an unfixed vulnerability.

You can expect an acknowledgement within a few days. There is no bug-bounty
program attached to this repository; reports are handled on a best-effort
basis and credited if you want to be.

## What is *not* in scope

Findings produced by scanning a third party with `reconx` are not
vulnerabilities in `reconx`. Report those to the owner of the affected asset
or through the relevant bug-bounty program.

## Supported versions

Only the latest release on `main` receives fixes.
