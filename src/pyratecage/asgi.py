"""Pure-standard-library ASGI 3.0 rate-limit middleware."""

from __future__ import annotations

import inspect
from typing import Any, Awaitable, Callable, Dict, List, Tuple

from .middleware_common import (
    compile_extraction_options,
    denied_json_body,
    extract_or_unidentified,
    validate_key_prefix,
    validate_limiter,
    validate_message,
)

_Scope = Dict[str, Any]
_Message = Dict[str, Any]
_Receive = Callable[[], Awaitable[_Message]]
_Send = Callable[[_Message], Awaitable[None]]


def _encode_headers(headers: object) -> List[Tuple[bytes, bytes]]:
    return [(str(name).lower().encode("latin-1"), str(value).encode("latin-1")) for name, value in headers]


def _filter_response_headers(raw_headers: object, rate_headers: object) -> List[Tuple[bytes, bytes]]:
    pairs: List[Tuple[bytes, bytes]] = []
    if isinstance(raw_headers, (list, tuple)):
        for pair in raw_headers:
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                continue
            name, value = pair
            if not isinstance(name, bytes) or not isinstance(value, bytes):
                continue
            pairs.append((name, value))
    rate_names = {str(name).lower().encode("latin-1") for name in rate_headers}
    return [pair for pair in pairs if pair[0].lower() not in rate_names]


class ASGIRateLimitMiddleware:
    """ASGI 3.0 middleware with no framework dependency.

    Only HTTP scopes are limited. Lifespan, websocket, and extension scopes are
    passed through unchanged. Duplicate forwarding headers are treated as
    malformed input rather than concatenated into a smuggling-prone value.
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
            raise TypeError("app must be an ASGI callable")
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

    async def _consume(self, key: str) -> object:
        aconsume = getattr(self.limiter, "aconsume", None)
        if callable(aconsume):
            return await aconsume(key)
        result = self.limiter.consume(key)
        if inspect.isawaitable(result):
            return await result
        return result

    def _forwarding_headers(self, scope: _Scope) -> Dict[str, object]:
        xff_values: List[object] = []
        forwarded_values: List[object] = []
        raw_headers = scope.get("headers", [])
        if isinstance(raw_headers, (list, tuple)):
            for pair in raw_headers:
                if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                    continue
                raw_name, raw_value = pair
                if not isinstance(raw_name, bytes) or not isinstance(raw_value, bytes):
                    continue
                name = raw_name.lower()
                if name == b"x-forwarded-for":
                    xff_values.append(raw_value.decode("latin-1"))
                elif name == b"forwarded":
                    forwarded_values.append(raw_value.decode("latin-1"))
        output: Dict[str, object] = {}
        if xff_values:
            output["x_forwarded_for"] = xff_values[0] if len(xff_values) == 1 else None
        if forwarded_values:
            output["forwarded"] = forwarded_values[0] if len(forwarded_values) == 1 else None
        return output

    async def _deny(self, send: _Send, decision: object) -> None:
        body = denied_json_body(decision.retry_after_seconds, self.message)
        headers = _encode_headers(decision.headers.items())
        headers.extend(
            [
                (b"cache-control", b"no-store"),
                (b"content-type", b"application/json; charset=utf-8"),
                (b"content-length", str(len(body)).encode("ascii")),
            ]
        )
        await send({"type": "http.response.start", "status": 429, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: _Scope, receive: _Receive, send: _Send) -> None:
        if not isinstance(scope, dict) or scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        socket_ip = client[0] if isinstance(client, (list, tuple)) and client else None
        header_kwargs = self._forwarding_headers(scope)
        client_ip = extract_or_unidentified(socket_ip, self.extraction, **header_kwargs)
        decision = await self._consume(self.key_prefix + ":" + client_ip)
        if not decision.allowed:
            await self._deny(send, decision)
            return

        async def rate_limited_send(message: _Message) -> None:
            if message.get("type") != "http.response.start":
                await send(message)
                return
            filtered = _filter_response_headers(message.get("headers", []), decision.headers)
            filtered.extend(_encode_headers(decision.headers.items()))
            updated = dict(message)
            updated["headers"] = filtered
            await send(updated)

        await self.app(scope, receive, rate_limited_send)


__all__ = ["ASGIRateLimitMiddleware"]
