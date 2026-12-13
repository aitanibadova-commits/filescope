# Security policy

## Supported versions

The latest release and the `main` branch receive fixes. Older releases do not; please upgrade.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **GitHub:** use [private vulnerability reporting](https://github.com/aitanibadova-commits/filescope/security/advisories/new)
  (Security tab → "Report a vulnerability"), or
- **Email:** aitanibadova@gmail.com with "security: filescope" in the subject.

Include the version or commit, the steps or input that trigger the problem, and what you expected
instead. For crashes on crafted input, attach the smallest input you have, or a script that
generates it.

I will acknowledge the report, keep you updated while I work on a fix, and credit you in the
release notes unless you prefer otherwise. Please give me a reasonable time to release a fix
before disclosing details publicly.

## Scope

In scope for **filescope**: crashes, hangs, memory errors or resource exhaustion (for example decompression bombs that bypass the limits) while parsing untrusted files.

Out of scope: problems that need an already-compromised machine or account, and findings from
automated scanners without a demonstrated impact.
