# Security policy

## Reporting a vulnerability

Please report vulnerabilities through GitHub Security Advisories for this
repository. Do not open a public issue, pull request or discussion for a
vulnerability report.

Include a minimal reproduction, the affected version, whether the issue depends
on non-default configuration, and the security impact. If you can, include a
failing test or a patch proposal privately in the advisory.

## Scope

In scope:

- proxy trust bypasses or forwarded-header spoofing
- IP or CIDR parser confusion
- cross-header fallback after malformed forwarding input
- memory exhaustion caused by keys, state or internal bookkeeping
- race conditions in the bundled stores or middleware
- token bucket, sliding-window or fixed-window correctness failures
- hashed-key collision or reserved-prefix confusion
- fail-open behavior contrary to configuration
- CLI file-reading or terminal-output safety failures

Out of scope:

- vulnerabilities requiring write access to the application process
- attacks on applications that explicitly trust every proxy
- absence of distributed state in the documented per-process memory store
- brute-force resistance lost through user-configured fail-open behavior
- framework behavior outside the documented WSGI or ASGI contracts

## Supported versions

Only the latest released minor version is planned to receive security fixes.
This repository is prepared for its first `1.0.0` release and does not claim an
already published PyPI artifact.

## Response expectations

Maintainers will acknowledge reports as soon as practical, assess impact, and
coordinate a fix and disclosure timeline with the reporter. There is no formal
service-level commitment.
