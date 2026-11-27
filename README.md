# pyratecage

`pyratecage` is a zero-dependency Python 3.9+ HTTP and API rate limiter and
brute-force shield. It combines deterministic sliding-window, fixed-window and
token-bucket algorithms, a memory-bounded LRU store, spoof-resistant client IP
extraction, IETF `RateLimit` headers, WSGI and ASGI 3.0 middleware, a static
configuration linter, and a small CLI.

The safe choice is the default. Forwarded headers are ignored unless the real
socket peer is inside an explicitly configured trusted proxy IP or CIDR range,
IPv6 clients are bucketed by `/64`, store failures deny requests, and the
in-memory store has a hard key-count bound.

## Publication status

This repository is prepared for publication as `pyratecage==1.0.0`, but the
package is not claimed to be published on PyPI yet. Until the first PyPI
release is announced in this repository, install from a reviewed local
checkout:

```sh
python -m pip install /path/to/pyratecage
```

After publication the intended command will be:

```sh
python -m pip install pyratecage
```

## Threat model

Rate limiting is one layer in a defense-in-depth control set. It slows brute
force, credential stuffing, inventory scraping, API abuse and accidental client
loops. It does not authenticate users, authorize actions, stop a distributed
botnet by itself, replace CAPTCHA or replace application-specific abuse logic.

`pyratecage` addresses failures that commonly make handwritten limiters unsafe:

- trusting attacker-controlled `X-Forwarded-For` or `Forwarded` headers
- using the leftmost forwarded entry merely because it was supplied first
- treating malformed forwarding input as permission to try another header
- accepting octal, decimal, hexadecimal or otherwise obfuscated IPv4 forms
- inconsistent handling of IPv4-mapped IPv6 addresses
- letting each rotating IPv6 interface identifier receive a fresh bucket
- unbounded memory growth caused by rotating IPs or user keys
- races in threaded WSGI workers or async ASGI workers
- fixed-window boundary burst doubling
- floating-point drift in long-running token buckets
- silent fail-open behavior during store outages
- oversized attacker-controlled keys colliding with hashed internal keys
- missing or inconsistent `RateLimit` and `Retry-After` response metadata

Outside scope: proxy correctness itself, TLS termination, bot classification,
authentication, authorization, account lockout policy, and durable multi-host
coordination. The bundled memory store is per-process. Multi-process or
multi-host deployments need a shared atomic store implementation.

## Quick start

```python
from pyratecage import create_rate_limiter

limiter = create_rate_limiter(
    limit=100,
    window_ms=60_000,
)

decision = limiter.consume("user-or-ip-key")
if not decision.allowed:
    print("retry in", decision.retry_after_seconds, "seconds")
```

A decision is frozen and contains stable machine-readable metadata:

```python
RateDecision(
    allowed=True,
    limit=100,
    remaining=99,
    reset_seconds=60,
    reset_at_ms=1710000060000,
    retry_after_seconds=0,
    key="ratecage:user-or-ip-key",
    headers={...},
    reason="ok",
    code="OK",
)
```

`consume` mutates state. `check` is an alias for `consume`. `peek` evaluates
without consuming capacity or writing state. Async applications can use
`aconsume`, `acheck` and `apeek`.

Per-request cost is strict and explicit:

```python
decision = limiter.consume("api-key", cost=5)
```

Cost must be an integer from 1 through 1,000,000. Booleans, floats, zero,
negative values, NaN and infinity are rejected.

## Algorithms

### Sliding-window counter

This is the default. It keeps a current-window count and a weighted previous
window count. It uses two counters per key rather than a timestamp list, so it
is memory-efficient while avoiding the doubled burst allowed at a fixed-window
boundary.

```python
limiter = create_rate_limiter(
    algorithm="sliding-window",
    limit=60,
    window_ms=60_000,
)
```

### Token bucket

Token bucket permits controlled bursts up to `capacity` and refills at
`refill_per_second`. Tiny floating-point residue is snapped so repeated exact
fractional cycles do not drift into visible errors.

```python
limiter = create_rate_limiter(
    algorithm="token-bucket",
    capacity=20,
    refill_per_second=2.0,
)
```

### Fixed window

Fixed window is available for compatibility with simple operational policies.
It can admit up to twice the configured limit around a boundary, so sliding
window is the safer default.

```python
limiter = create_rate_limiter(
    algorithm="fixed-window",
    limit=60,
    window_ms=60_000,
)
```

## Spoof-resistant client IP extraction

Forwarded headers are not trusted by default:

```python
from pyratecage import extract_client_ip

extract_client_ip(
    "203.0.113.10",
    "198.51.100.20",
)
# "203.0.113.10"
```

Trust only proxy addresses you operate:

```python
extract_client_ip(
    "10.0.0.8",
    "198.51.100.20, 10.0.0.9",
    trusted_proxies=["10.0.0.0/8"],
)
# "198.51.100.20"
```

The chain is walked right-to-left. Trusted proxy hops are skipped, and the
nearest untrusted candidate is selected. If every hop is trusted, the leftmost
hop is used as the only remaining candidate.

If `X-Forwarded-For` is present but malformed, empty, oversized or not a
string, extraction fails closed to the socket IP. It never falls back to the
separately attacker-controlled `Forwarded` header in that case. RFC 7239
`Forwarded` is used only when `X-Forwarded-For` is absent.

IPv4-mapped IPv6 input such as `::ffff:192.0.2.1` is normalized to
`192.0.2.1` both for proxy trust matching and for bucket identity. IPv6 output
is bucketed to `/64` by default:

```python
extract_client_ip("2001:db8:abcd:1234::99")
# "2001:db8:abcd:1234::"
```

Set `ipv6_prefix` only after understanding your network allocation. Setting it
to `False` or `128` gives each interface identifier its own bucket and can let
a client rotate through a `/64` to bypass limits.

## Memory-bounded stores

```python
from pyratecage import MemoryRateStore, create_rate_limiter

store = MemoryRateStore(max_keys=50_000)
limiter = create_rate_limiter(limit=60, window_ms=60_000, store=store)
```

The synchronous store uses an `OrderedDict` LRU layout and a thread lock. It
prunes expired entries opportunistically, evicts least-recently-used keys when
the hard cap is reached, and never grows beyond `max_keys`.

`AsyncMemoryRateStore` exposes async `get`, `set`, `update`, `delete`, `clear`
and `prune_expired` methods with the same bounded semantics.

A custom store must provide `get(key)` and `set(key, value, ttl_ms)`. If it
provides `update(key, updater, ttl_ms)`, that operation should atomically read,
modify and write state. Without atomic `update`, `pyratecage` serializes
operations only inside the current limiter instance. Redis or SQL adapters
should use a Lua script, transaction or equivalent atomic primitive.

Store errors fail closed by default:

```python
limiter = create_rate_limiter(on_store_error="deny")
```

`on_store_error="allow"` is available only as an explicit availability-first
opt-in and is flagged by the linter.

Oversized keys are hashed with SHA-256. User input beginning with the reserved
`sha256:` marker is always rehashed, so a caller cannot type a literal digest
that collides with an internal hashed bucket.

## Headers

Allowed and denied decisions can emit:

- `RateLimit-Policy`
- `RateLimit`
- `X-RateLimit-Limit`
- `X-RateLimit-Remaining`
- `X-RateLimit-Reset`
- `Retry-After` on denial

The modern IETF fields are always emitted unless `include_headers=False`.
Legacy `X-RateLimit-*` fields are emitted by default and can be disabled with
`legacy_headers=False`. Middleware adds `Cache-Control: no-store` to its 429
responses.

## WSGI middleware

```python
from pyratecage import WSGIRateLimitMiddleware, create_rate_limiter

limiter = create_rate_limiter(limit=100, window_ms=60_000)


def app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]


application = WSGIRateLimitMiddleware(
    app,
    limiter,
    trusted_proxies=["10.0.0.0/8"],
)
```

The adapter reads the socket peer from `REMOTE_ADDR`, evaluates forwarding
headers only when that peer is trusted, injects rate headers into successful
responses, returns a JSON 429 body on denial, passes through `exc_info`, and
preserves application iterable `close` behavior.

## ASGI middleware

```python
from pyratecage import ASGIRateLimitMiddleware, create_rate_limiter

limiter = create_rate_limiter(limit=100, window_ms=60_000)


async def app(scope, receive, send):
    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [(b"content-type", b"text/plain")],
    })
    await send({"type": "http.response.body", "body": b"ok"})


application = ASGIRateLimitMiddleware(
    app,
    limiter,
    trusted_proxies=["10.0.0.0/8"],
)
```

The adapter is pure standard-library ASGI 3.0. It limits only HTTP scopes and
passes `lifespan`, `websocket` and extension scopes through unchanged. It reads
raw header pairs, so duplicate `x-forwarded-for` or `forwarded` fields are
treated as malformed instead of being concatenated into ambiguous input.

## Static configuration linter

```python
from pyratecage import lint_rate_limit_config

findings = lint_rate_limit_config({
    "maxKeys": None,
    "trustedProxies": ["0.0.0.0/0"],
    "ipv6Prefix": False,
    "onStoreError": "allow",
})
```

Important finding codes include:

| Code | Severity | Meaning |
| --- | --- | --- |
| `RATECAGE_TRUST_ALL_PROXIES` | error | every proxy is trusted, making forwarding headers attacker controlled |
| `RATECAGE_UNBOUNDED_STORE` | error | key storage lacks a practical finite bound |
| `RATECAGE_IPV6_HOST_BUCKET_BYPASS` | error | IPv6 host bucketing allows interface identifier rotation bypasses |
| `RATECAGE_FAIL_OPEN_STORE` | error | store outages allow requests |
| `RATECAGE_EXCESSIVE_WINDOW_OR_LIMIT` | warning | policy is too loose to be useful brute-force protection |
| `RATECAGE_MISSING_KEY_CAP` | warning | no explicit key cap is configured |
| `RATECAGE_INVALID_TRUSTED_PROXY` | error | a trusted proxy entry is not a strict IP or CIDR |
| `RATECAGE_UNKNOWN_ALGORITHM` | error | algorithm is not one of the supported values |
| `RATECAGE_INVALID_COST` | error | cost is outside the strict integer contract |

## CLI

```sh
pyratecage lint-config --config rate-limit.json
pyratecage lint-config --config rate-limit.json --json
pyratecage check-ip --socket 10.0.0.8 --xff "198.51.100.20" --trust 10.0.0.0/8
pyratecage check-ip --socket 10.0.0.8 --xff "2001:db8:abcd:1234::99" --trust 10.0.0.0/8 --json
```

Exit codes:

- `0`: successful check, or lint completed with no findings
- `1`: lint completed and findings were reported
- `2`: invalid arguments, invalid input, or an unsafe config file read

`lint-config` rejects symlinks, directories, FIFOs, devices, duplicate JSON
keys, non-standard JSON constants, invalid UTF-8 and files over 1 MiB. Terminal
control sequences and bidirectional controls are neutralized in CLI diagnostics.

## Development

Run the standard-library test suite:

```sh
PYTHONPATH=src python -m unittest discover -s tests
```

The package has no runtime dependencies. Source is typed and includes
`py.typed`. Python 3.9 through 3.13 are supported. The verified standard-library
suite contains 1303 independently counted tests.

## Security

Read `SECURITY.md` before reporting a vulnerability. Please do not open a
public issue for an exploitable vulnerability report.
