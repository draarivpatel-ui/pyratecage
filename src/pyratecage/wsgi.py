"""Zero-dependency WSGI rate-limit middleware."""

from __future__ import annotations

from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .middleware_common import (
    compile_extraction_options,
    denied_json_body,
    extract_or_unidentified,
    validate_key_prefix,
    validate_limiter,
    validate_message,
    without_rate_headers,
)


class _ClosingIterable:
    def __init__(self, iterable: Iterable[bytes]) -> None:
        self._iterable = iterable
        self._iterator = iter(iterable)

    def __iter__(self) -> "_ClosingIterable":
        return self

    def __next__(self) -> bytes:
        return next(self._iterator)

    def close(self) -> None:
        close = getattr(self._iterable, "close", None)
        if callable(close):
            close()


class WSGIRateLimitMiddleware:
    """WSGI middleware that extracts REMOTE_ADDR conservatively.

    Forwarding headers are trusted only when the configured trusted proxy
    snapshot matches the actual socket peer. Application iterables keep their
    close method through a small delegating wrapper.
    """

    def __init__(
        self,
        app: Callable,
        limiter: object = None,
        *,
        trusted_proxies: object = (),
        max_forwarded_hops: object = 16,
        max_forwarded_header_bytes: object = 2048,
        ipv6_prefix: object = 64,
        key_prefix: object = None,
        message: object = None,
    ) -> None:
        if not callable(app):
            raise TypeError("app must be a WSGI callable")
        self.app = app
        self.limiter = validate_limiter(limiter)
        self.extraction = compile_extraction_options(
            trusted_proxies,
            max_forwarded_hops,
            max_forwarded_header_bytes,
            ipv6_prefix,
        )
        self.key_prefix = validate_key_prefix(key_prefix)
        self.message = validate_message(message)

    def _deny(self, start_response: Callable, decision: object) -> List[bytes]:
        body = denied_json_body(decision.retry_after_seconds, self.message)
        headers = [(name, value) for name, value in decision.headers.items()]
        headers.append(("Cache-Control", "no-store"))
        headers.append(("Content-Type", "application/json; charset=utf-8"))
        headers.append(("Content-Length", str(len(body))))
        start_response("429 Too Many Requests", headers)
        return [body]

    def __call__(self, environ: dict, start_response: Callable) -> Iterable[bytes]:
        socket_ip = environ.get("REMOTE_ADDR") if isinstance(environ, dict) else None
        header_kwargs = {}
        if isinstance(environ, dict):
            if "HTTP_X_FORWARDED_FOR" in environ:
                header_kwargs["x_forwarded_for"] = environ.get("HTTP_X_FORWARDED_FOR")
            if "HTTP_FORWARDED" in environ:
                header_kwargs["forwarded"] = environ.get("HTTP_FORWARDED")
        client_ip = extract_or_unidentified(socket_ip, self.extraction, **header_kwargs)
        decision = self.limiter.consume(self.key_prefix + ":" + client_ip)
        if not decision.allowed:
            return self._deny(start_response, decision)

        def rate_limited_start_response(status: str, headers: list, exc_info: object = None) -> object:
            merged = without_rate_headers(list(headers), decision.headers)
            merged.extend((name, value) for name, value in decision.headers.items())
            if exc_info is None:
                return start_response(status, merged)
            return start_response(status, merged, exc_info)

        iterable = self.app(environ, rate_limited_start_response)
        return _ClosingIterable(iterable)


__all__ = ["WSGIRateLimitMiddleware"]
