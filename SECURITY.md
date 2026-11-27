# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pyratecage/security/advisories/new). Do not open a public issue, pull request or discussion for an unpatched vulnerability.

Include:

- The affected pyratecage version or commit.
- The Python version, operating system and whether the issue uses WSGI, ASGI, middleware, storage or the CLI.
- A minimal reproduction and the relevant policy configuration.
- Whether the issue depends on non-default configuration.
- The expected security property, observed result and impact.

Do not include real secrets, production traffic, personal data or third-party private data in a report.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- Proxy trust bypasses or forwarded-header spoofing.
- IP or CIDR parser confusion.
- Cross-header fallback after malformed forwarding input.
- Memory exhaustion caused by keys, state or internal bookkeeping.
- Race conditions in the bundled stores or middleware.
- Token bucket, sliding-window or fixed-window correctness failures.
- Hashed-key collision or reserved-prefix confusion.
- Fail-open behavior contrary to configuration.
- CLI file-reading or terminal-output safety failures.

Out of scope:

- Vulnerabilities requiring write access to the application process.
- Attacks on applications that explicitly trust every proxy.
- Absence of distributed state in the documented per-process memory store.
- Brute-force resistance lost through user-configured fail-open behavior.
- Framework behavior outside the documented WSGI or ASGI contracts.

## Security design notes

The safe choice is the default. Forwarded headers are ignored unless the real socket peer is inside an explicitly configured trusted proxy IP or CIDR range, IPv6 clients are bucketed by `/64`, store failures deny requests and the in-memory store has a hard key-count bound.
