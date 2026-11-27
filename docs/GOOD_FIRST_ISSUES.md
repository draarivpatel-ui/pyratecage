# Good first issues

These ten starter specifications are intentionally narrow. Each should include
regression tests and documentation when behavior changes.

## 1. Redis store reference adapter design

Write a design note and interface contract for a Redis-backed store using an
atomic Lua read-modify-write script. Do not add Redis as a dependency. Define
exact state serialization, TTL handling, error mapping and a compatibility test
harness that can run against a fake in-memory adapter.

## 2. Framework integration examples

Add small copyable examples for a mainstream WSGI application and a mainstream
ASGI application without importing those frameworks in the package or test
suite. Explain where proxy trust must be configured and include a warning that
forwarded headers remain ignored by default.

## 3. Configuration schema export

Define a JSON Schema document for the linter input format. Cover camelCase and
snake_case aliases already accepted by the linter, enum values, integer bounds
and examples. Add tests validating that every linter finding path names a real
schema field where practical.

## 4. Linter severity overrides

Design and implement an optional policy object that can downgrade selected
warnings or suppress a documented finding instance by exact code and path.
The default must remain unchanged, errors must not become passes silently, and
every suppression must be visible in output metadata.

## 5. CLI configuration smoke fixture generator

Add a `lint-config --write-example` mode or companion command that writes a
safe minimal JSON configuration. It must refuse to overwrite an existing file,
use restrictive file permissions where the platform supports them, and print
the exact next command to run.

## 6. ASGI extension conformance tests

Expand the ASGI test harness for HTTP response trailers, pathsend extensions,
early response hints and malformed response header shapes. The middleware must
pass unknown message types through byte-for-byte and must only rewrite the
first response start headers.

## 7. WSGI write-callable conformance tests

Add tests proving that applications using the write callable returned by
`start_response` receive rate headers exactly once, that `exc_info` is passed
unchanged, and that iterable `close` is delegated even when iteration raises.

## 8. Decision serialization helper

Add a public `rate_decision_to_dict` helper that converts a frozen decision to
plain JSON-compatible data without mutating or weakening the original object.
Include precise key names, integer types and a test that headers remain a
plain mapping snapshot.

## 9. IPv6 deployment guidance

Write a short operational guide for choosing `ipv6_prefix` at `/48`, `/56`,
`/64` and narrower boundaries. Include examples for residential rotation,
carrier-grade NAT, and controlled enterprise networks. Add linter coverage if
new machine-checkable rules are introduced.

## 10. Performance benchmark harness

Create an opt-in benchmark script measuring single-threaded consume, peek,
LRU eviction and concurrent memory-store throughput. It must print environment
details, avoid network access, enforce runtime bounds, and never become a
runtime dependency of the package.
