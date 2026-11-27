"""WSGI middleware behavior and contract tests."""

from __future__ import annotations

import unittest

from pyratecage import MemoryRateStore, RateCageError, WSGIRateLimitMiddleware, create_rate_limiter

from _support import ManualClock


def simple_app(environ, start_response):
    start_response("200 OK", [("Content-Type", "text/plain")])
    return [b"ok"]


def run_wsgi(app, environ):
    captured = {}

    def start_response(status, headers, exc_info=None):
        captured["status"] = status
        captured["headers"] = list(headers)
        captured["exc_info"] = exc_info
        return lambda data: captured.setdefault("written", []).append(data)

    iterable = app(environ, start_response)
    body = b"".join(iterable)
    if hasattr(iterable, "close"):
        iterable.close()
    captured["body"] = body + b"".join(captured.get("written", []))
    return captured


def header_map(response):
    output = {}
    for name, value in response["headers"]:
        output.setdefault(name.lower(), []).append(value)
    return output


def make(limit=1, clock=None, **kwargs):
    clock = clock or ManualClock()
    limiter = create_rate_limiter(limit=limit, window_ms=1000, now=clock)
    return WSGIRateLimitMiddleware(simple_app, limiter, **kwargs), limiter, clock


class TestWSGIMiddleware(unittest.TestCase):
    def test_allowed_response_injects_rate_headers(self):
        app, limiter, clock = make()
        response = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        headers = header_map(response)
        self.assertEqual(response["status"], "200 OK")
        self.assertEqual(response["body"], b"ok")
        self.assertIn("ratelimit-policy", headers)
        self.assertIn("ratelimit", headers)
        self.assertIn("x-ratelimit-limit", headers)
        self.assertNotIn("retry-after", headers)

    def test_denied_response_is_429_json_no_store(self):
        app, limiter, clock = make(limit=1)
        first = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        second = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        headers = header_map(second)
        self.assertEqual(first["status"], "200 OK")
        self.assertEqual(second["status"], "429 Too Many Requests")
        self.assertEqual(headers["cache-control"], ["no-store"])
        self.assertEqual(headers["content-type"], ["application/json; charset=utf-8"])
        self.assertIn("retry-after", headers)
        self.assertGreaterEqual(int(headers["retry-after"][0]), 1)
        self.assertIn(b'"error":"rate_limited"', second["body"])
        self.assertIn(b'"retryAfterSeconds":', second["body"])
        self.assertEqual(headers["content-length"], [str(len(second["body"]))])

    def test_forwarded_header_ignored_by_default(self):
        app, limiter, clock = make(limit=1)
        environ = {"REMOTE_ADDR": "203.0.113.10", "HTTP_X_FORWARDED_FOR": "198.51.100.20"}
        self.assertEqual(run_wsgi(app, environ)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, environ)["status"], "429 Too Many Requests")

    def test_trusted_forwarded_header_creates_client_bucket(self):
        app, limiter, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        first = {"REMOTE_ADDR": "10.0.0.8", "HTTP_X_FORWARDED_FOR": "198.51.100.20"}
        second = {"REMOTE_ADDR": "10.0.0.8", "HTTP_X_FORWARDED_FOR": "198.51.100.21"}
        self.assertEqual(run_wsgi(app, first)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, second)["status"], "200 OK")

    def test_spoofed_xff_cannot_rotate_bucket_without_trust(self):
        app, limiter, clock = make(limit=1)
        first = {"REMOTE_ADDR": "203.0.113.10", "HTTP_X_FORWARDED_FOR": "198.51.100.20"}
        second = {"REMOTE_ADDR": "203.0.113.10", "HTTP_X_FORWARDED_FOR": "198.51.100.21"}
        self.assertEqual(run_wsgi(app, first)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, second)["status"], "429 Too Many Requests")

    def test_malformed_xff_fails_closed_to_socket(self):
        app, limiter, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        base = {"REMOTE_ADDR": "10.0.0.8"}
        self.assertEqual(run_wsgi(app, dict(base, HTTP_X_FORWARDED_FOR="malformed"))["status"], "200 OK")
        self.assertEqual(run_wsgi(app, dict(base, HTTP_X_FORWARDED_FOR="malformed-again"))["status"], "429 Too Many Requests")

    def test_malformed_xff_does_not_fall_back_to_forwarded(self):
        app, limiter, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        environ = {
            "REMOTE_ADDR": "10.0.0.8",
            "HTTP_X_FORWARDED_FOR": "malformed",
            "HTTP_FORWARDED": "for=198.51.100.20",
        }
        self.assertEqual(run_wsgi(app, environ)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, environ)["status"], "429 Too Many Requests")

    def test_forwarded_header_used_when_xff_absent(self):
        app, limiter, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        first = {"REMOTE_ADDR": "10.0.0.8", "HTTP_FORWARDED": "for=198.51.100.20"}
        second = {"REMOTE_ADDR": "10.0.0.8", "HTTP_FORWARDED": "for=198.51.100.21"}
        self.assertEqual(run_wsgi(app, first)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, second)["status"], "200 OK")

    def test_nonstring_xff_blocks_forwarded_fallback(self):
        app, limiter, clock = make(limit=1, trusted_proxies=["10.0.0.0/8"])
        environ = {
            "REMOTE_ADDR": "10.0.0.8",
            "HTTP_X_FORWARDED_FOR": ["198.51.100.20"],
            "HTTP_FORWARDED": "for=198.51.100.20",
        }
        self.assertEqual(run_wsgi(app, environ)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, environ)["status"], "429 Too Many Requests")

    def test_missing_socket_uses_shared_unidentified_bucket(self):
        app, limiter, clock = make(limit=1)
        self.assertEqual(run_wsgi(app, {})["status"], "200 OK")
        self.assertEqual(run_wsgi(app, {})["status"], "429 Too Many Requests")

    def test_invalid_socket_uses_unidentified_bucket(self):
        app, limiter, clock = make(limit=1)
        self.assertEqual(run_wsgi(app, {"REMOTE_ADDR": "not-ip"})["status"], "200 OK")
        self.assertEqual(run_wsgi(app, {"REMOTE_ADDR": "also-not-ip"})["status"], "429 Too Many Requests")

    def test_existing_rate_headers_are_replaced_not_duplicated(self):
        def app_with_headers(environ, start_response):
            start_response(
                "200 OK",
                [
                    ("RateLimit", "forged"),
                    ("X-RateLimit-Limit", "forged"),
                    ("Content-Type", "text/plain"),
                ],
            )
            return [b"ok"]

        limiter = create_rate_limiter(limit=5, window_ms=1000, now=ManualClock())
        app = WSGIRateLimitMiddleware(app_with_headers, limiter)
        response = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        headers = header_map(response)
        self.assertEqual(len(headers["ratelimit"]), 1)
        self.assertNotEqual(headers["ratelimit"][0], "forged")
        self.assertEqual(len(headers["x-ratelimit-limit"]), 1)

    def test_close_is_delegated(self):
        closed = []

        class Iterable:
            def __iter__(self):
                return iter([b"ok"])

            def close(self):
                closed.append(True)

        def closing_app(environ, start_response):
            start_response("200 OK", [])
            return Iterable()

        limiter = create_rate_limiter(now=ManualClock())
        app = WSGIRateLimitMiddleware(closing_app, limiter)
        iterable = app({"REMOTE_ADDR": "203.0.113.10"}, lambda status, headers, exc_info=None: None)
        self.assertEqual(list(iterable), [b"ok"])
        iterable.close()
        self.assertEqual(closed, [True])

    def test_exc_info_is_passed_through(self):
        marker = (RuntimeError, RuntimeError("x"), None)

        def exc_app(environ, start_response):
            start_response("500 Internal Server Error", [], marker)
            return [b"error"]

        limiter = create_rate_limiter(now=ManualClock())
        app = WSGIRateLimitMiddleware(exc_app, limiter)
        response = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        self.assertIs(response["exc_info"], marker)

    def test_write_callable_is_preserved(self):
        def write_app(environ, start_response):
            write = start_response("200 OK", [])
            write(b"written")
            return []

        limiter = create_rate_limiter(now=ManualClock())
        app = WSGIRateLimitMiddleware(write_app, limiter)
        response = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        self.assertEqual(response["body"], b"written")
        self.assertIn("ratelimit", header_map(response))

    def test_application_exception_propagates(self):
        def broken(environ, start_response):
            raise RuntimeError("application failed")

        limiter = create_rate_limiter(now=ManualClock())
        app = WSGIRateLimitMiddleware(broken, limiter)
        with self.assertRaises(RuntimeError):
            app({"REMOTE_ADDR": "203.0.113.10"}, lambda status, headers, exc_info=None: None)

    def test_ipv6_socket_is_bucketed(self):
        app, limiter, clock = make(limit=1)
        first = {"REMOTE_ADDR": "2001:db8:abcd:1234::1"}
        second = {"REMOTE_ADDR": "2001:db8:abcd:1234::2"}
        self.assertEqual(run_wsgi(app, first)["status"], "200 OK")
        self.assertEqual(run_wsgi(app, second)["status"], "429 Too Many Requests")

    def test_constructor_rejects_invalid_app(self):
        with self.assertRaises(TypeError):
            WSGIRateLimitMiddleware(object(), create_rate_limiter(now=ManualClock()))

    def test_constructor_rejects_invalid_limiter(self):
        with self.assertRaises(RateCageError):
            WSGIRateLimitMiddleware(simple_app, object())

    def test_constructor_rejects_invalid_key_prefix(self):
        with self.assertRaises(RateCageError):
            WSGIRateLimitMiddleware(simple_app, create_rate_limiter(now=ManualClock()), key_prefix="bad\n")

    def test_constructor_rejects_invalid_message(self):
        with self.assertRaises(RateCageError):
            WSGIRateLimitMiddleware(simple_app, create_rate_limiter(now=ManualClock()), message="bad\x00")

    def test_custom_message_in_denied_body(self):
        app, limiter, clock = make(limit=1, message="Slow down")
        run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        response = run_wsgi(app, {"REMOTE_ADDR": "203.0.113.10"})
        self.assertIn(b"Slow down", response["body"])


if __name__ == "__main__":
    unittest.main()
