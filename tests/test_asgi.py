"""ASGI 3.0 middleware behavior and contract tests."""

from __future__ import annotations

import asyncio
import unittest

from pyratecage import ASGIRateLimitMiddleware, RateCageError, create_rate_limiter

from _support import ManualClock


async def simple_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"ok"})


def run_asgi(app, scope):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    async def run():
        await app(scope, receive, send)

    asyncio.run(run())
    return messages


def response_parts(messages):
    start = next(message for message in messages if message["type"] == "http.response.start")
    body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
    return start, body


def header_map(start):
    output = {}
    for name, value in start.get("headers", []):
        output.setdefault(name.lower(), []).append(value)
    return output


def make(limit=1, app=simple_app, **kwargs):
    clock = ManualClock()
    limiter = create_rate_limiter(limit=limit, window_ms=1000, now=clock)
    return ASGIRateLimitMiddleware(app, limiter, **kwargs), clock


def http_scope(headers=(), client=("203.0.113.10", 12345)):
    return {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "https",
        "path": "/",
        "query_string": b"",
        "root_path": "",
        "headers": list(headers),
        "client": client,
        "server": ("example.com", 443),
    }


class TestASGIMiddleware(unittest.TestCase):
    def test_allowed_response_injects_rate_headers(self):
        app, clock = make()
        messages = run_asgi(app, http_scope())
        start, body = response_parts(messages)
        headers = header_map(start)
        self.assertEqual(start["status"], 200)
        self.assertEqual(body, b"ok")
        self.assertIn(b"ratelimit-policy", headers)
        self.assertIn(b"ratelimit", headers)
        self.assertIn(b"x-ratelimit-limit", headers)
        self.assertNotIn(b"retry-after", headers)

    def test_denied_response_is_429_json_no_store(self):
        app, clock = make(limit=1)
        run_asgi(app, http_scope())
        messages = run_asgi(app, http_scope())
        start, body = response_parts(messages)
        headers = header_map(start)
        self.assertEqual(start["status"], 429)
        self.assertEqual(headers[b"cache-control"], [b"no-store"])
        self.assertEqual(headers[b"content-type"], [b"application/json; charset=utf-8"])
        self.assertIn(b"retry-after", headers)
        self.assertGreaterEqual(int(headers[b"retry-after"][0]), 1)
        self.assertIn(b'"error":"rate_limited"', body)
        self.assertEqual(headers[b"content-length"], [str(len(body)).encode("ascii")])

    def test_forwarded_header_ignored_by_default(self):
        app, clock = make(limit=1)
        scope = http_scope([(b"x-forwarded-for", b"198.51.100.20")])
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 429)

    def test_trusted_forwarded_header_creates_client_bucket(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        first = http_scope([(b"x-forwarded-for", b"198.51.100.20")], client)
        second = http_scope([(b"x-forwarded-for", b"198.51.100.21")], client)
        self.assertEqual(response_parts(run_asgi(app, first))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, second))[0]["status"], 200)

    def test_spoofed_xff_cannot_rotate_bucket_without_trust(self):
        app, clock = make(limit=1)
        first = http_scope([(b"x-forwarded-for", b"198.51.100.20")])
        second = http_scope([(b"x-forwarded-for", b"198.51.100.21")])
        self.assertEqual(response_parts(run_asgi(app, first))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, second))[0]["status"], 429)

    def test_duplicate_xff_is_not_concatenated_or_smuggled(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        scope = http_scope(
            [
                (b"x-forwarded-for", b"198.51.100.20"),
                (b"x-forwarded-for", b"198.51.100.21"),
            ],
            client,
        )
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)
        changing = http_scope(
            [
                (b"x-forwarded-for", b"198.51.100.22"),
                (b"x-forwarded-for", b"198.51.100.23"),
            ],
            client,
        )
        self.assertEqual(response_parts(run_asgi(app, changing))[0]["status"], 429)

    def test_duplicate_forwarded_is_malformed(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        scope = http_scope(
            [
                (b"forwarded", b"for=198.51.100.20"),
                (b"forwarded", b"for=198.51.100.21"),
            ],
            client,
        )
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 429)

    def test_malformed_xff_does_not_fall_back_to_forwarded(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        scope = http_scope(
            [
                (b"x-forwarded-for", b"malformed"),
                (b"forwarded", b"for=198.51.100.20"),
            ],
            client,
        )
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 429)

    def test_forwarded_header_used_when_xff_absent(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        first = http_scope([(b"forwarded", b"for=198.51.100.20")], client)
        second = http_scope([(b"forwarded", b"for=198.51.100.21")], client)
        self.assertEqual(response_parts(run_asgi(app, first))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, second))[0]["status"], 200)

    def test_header_names_are_case_insensitive(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        scope = http_scope([(b"X-Forwarded-For", b"198.51.100.20")], ("10.0.0.8", 1234))
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)

    def test_missing_client_uses_unidentified_bucket(self):
        app, clock = make(limit=1)
        scope = http_scope(client=None)
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, scope))[0]["status"], 429)

    def test_latin1_whitespace_bytes_do_not_smuggle_xff_address(self):
        app, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        client = ("10.0.0.8", 1234)
        first = http_scope([(b"x-forwarded-for", b"\xa0198.51.100.20\xa0")], client)
        second = http_scope([(b"x-forwarded-for", b"\x85198.51.100.21\x85")], client)
        self.assertEqual(response_parts(run_asgi(app, first))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, second))[0]["status"], 429)

    def test_injected_rate_header_names_are_lowercase(self):
        app, clock = make()
        start, body = response_parts(run_asgi(app, http_scope()))
        names = [name for name, value in start["headers"]]
        self.assertTrue(names)
        self.assertEqual(names, [name.lower() for name in names])

    def test_existing_rate_headers_are_replaced_not_duplicated(self):
        async def forged_app(scope, receive, send):
            await send(
                {
                    "type": "http.response.start",
                    "status": 200,
                    "headers": [(b"ratelimit", b"forged"), (b"x-ratelimit-limit", b"forged")],
                }
            )
            await send({"type": "http.response.body", "body": b"ok"})

        app, clock = make(app=forged_app)
        start, body = response_parts(run_asgi(app, http_scope()))
        headers = header_map(start)
        self.assertEqual(len(headers[b"ratelimit"]), 1)
        self.assertNotEqual(headers[b"ratelimit"][0], b"forged")
        self.assertEqual(len(headers[b"x-ratelimit-limit"]), 1)

    def test_non_start_messages_pass_unchanged(self):
        async def rich_app(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"first", "more_body": True})
            await send({"type": "http.response.trailers", "headers": [], "more_trailers": False})
            await send({"type": "http.response.body", "body": b"last", "more_body": False})

        app, clock = make(app=rich_app)
        messages = run_asgi(app, http_scope())
        kinds = [message["type"] for message in messages]
        self.assertEqual(kinds, ["http.response.start", "http.response.body", "http.response.trailers", "http.response.body"])
        trailer = messages[2]
        self.assertEqual(trailer, {"type": "http.response.trailers", "headers": [], "more_trailers": False})

    def test_websocket_scope_passes_through_without_consuming(self):
        called = []

        async def websocket_app(scope, receive, send):
            called.append(scope["type"])
            await send({"type": "websocket.accept"})

        app, clock = make(limit=1, app=websocket_app)
        for _ in range(3):
            messages = run_asgi(app, {"type": "websocket", "headers": [], "client": ("203.0.113.10", 1)})
            self.assertEqual(messages, [{"type": "websocket.accept"}])
        self.assertEqual(called, ["websocket", "websocket", "websocket"])

    def test_lifespan_scope_passes_through(self):
        called = []

        async def lifespan_app(scope, receive, send):
            called.append(scope["type"])
            await send({"type": "lifespan.startup.complete"})

        app, clock = make(app=lifespan_app)
        messages = run_asgi(app, {"type": "lifespan"})
        self.assertEqual(messages, [{"type": "lifespan.startup.complete"}])
        self.assertEqual(called, ["lifespan"])

    def test_application_exception_propagates(self):
        async def broken(scope, receive, send):
            raise RuntimeError("application failed")

        app, clock = make(app=broken)
        with self.assertRaises(RuntimeError):
            run_asgi(app, http_scope())

    def test_ipv6_socket_is_bucketed(self):
        app, clock = make(limit=1)
        first = http_scope(client=("2001:db8:abcd:1234::1", 1))
        second = http_scope(client=("2001:db8:abcd:1234::2", 1))
        self.assertEqual(response_parts(run_asgi(app, first))[0]["status"], 200)
        self.assertEqual(response_parts(run_asgi(app, second))[0]["status"], 429)

    def test_constructor_rejects_invalid_app(self):
        with self.assertRaises(TypeError):
            ASGIRateLimitMiddleware(object(), create_rate_limiter(now=ManualClock()))

    def test_constructor_rejects_invalid_limiter(self):
        with self.assertRaises(RateCageError):
            ASGIRateLimitMiddleware(simple_app, object())

    def test_custom_message_in_denied_body(self):
        app, clock = make(limit=1, message="Slow down")
        run_asgi(app, http_scope())
        start, body = response_parts(run_asgi(app, http_scope()))
        self.assertIn(b"Slow down", body)


if __name__ == "__main__":
    unittest.main()
