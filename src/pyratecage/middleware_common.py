"""Shared validation helpers for framework middleware adapters."""

from __future__ import annotations

import json
import re
from typing import Mapping, Optional

from .core import create_rate_limiter
from .errors import RateCageError
from .ip import extract_client_ip, validate_forwarding_options

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _utf8_len(value: str) -> Optional[int]:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return None


def validate_limiter(limiter: object) -> object:
    if limiter is None:
        return create_rate_limiter()
    if not callable(getattr(limiter, "consume", None)) or not callable(getattr(limiter, "peek", None)):
        raise RateCageError("ERR_RATECAGE_INVALID_OPTIONS", "limiter must be created by create_rate_limiter", field="limiter")
    return limiter


def validate_key_prefix(value: object) -> str:
    if value is None:
        return "ip"
    length = _utf8_len(value) if isinstance(value, str) else None
    if not isinstance(value, str) or not value or length is None or length > 64 or _CONTROL_CHARS_RE.search(value):
        raise RateCageError(
            "ERR_RATECAGE_INVALID_OPTIONS",
            "key_prefix must be a non-empty string of at most 64 bytes without control characters",
            field="key_prefix",
        )
    return value


def validate_message(value: object) -> str:
    if value is None:
        return "Too many requests"
    length = _utf8_len(value) if isinstance(value, str) else None
    if not isinstance(value, str) or not value or length is None or length > 200 or _CONTROL_CHARS_RE.search(value):
        raise RateCageError(
            "ERR_RATECAGE_INVALID_OPTIONS",
            "message must be a short string without control characters",
            field="message",
        )
    return value


def compile_extraction_options(
    trusted_proxies: object = (),
    max_forwarded_hops: object = 16,
    max_forwarded_header_bytes: object = 2048,
    ipv6_prefix: object = 64,
) -> Mapping[str, object]:
    trusted, hops, byte_cap, prefix = validate_forwarding_options(
        trusted_proxies,
        max_forwarded_hops,
        max_forwarded_header_bytes,
        ipv6_prefix,
    )
    return {
        "trusted_proxies": trusted,
        "max_forwarded_hops": hops,
        "max_forwarded_header_bytes": byte_cap,
        "ipv6_prefix": prefix,
    }


def extract_or_unidentified(socket_ip: object, settings: Mapping[str, object], **headers: object) -> str:
    if not isinstance(socket_ip, str):
        return "unidentified"
    try:
        return extract_client_ip(
            socket_ip,
            trusted_proxies=settings["trusted_proxies"],
            max_forwarded_hops=settings["max_forwarded_hops"],
            max_forwarded_header_bytes=settings["max_forwarded_header_bytes"],
            ipv6_prefix=settings["ipv6_prefix"],
            **headers,
        )
    except Exception:
        return "unidentified"


def denied_json_body(retry_after_seconds: int, message: str) -> bytes:
    return json.dumps(
        {
            "error": "rate_limited",
            "message": message,
            "retryAfterSeconds": retry_after_seconds,
        },
        separators=(",", ":"),
    ).encode("utf-8")


def without_rate_headers(headers: list, rate_headers: Mapping[str, str]) -> list:
    names = {name.lower() for name in rate_headers}
    return [pair for pair in headers if str(pair[0]).lower() not in names]


__all__ = [
    "compile_extraction_options",
    "denied_json_body",
    "extract_or_unidentified",
    "validate_key_prefix",
    "validate_limiter",
    "validate_message",
    "without_rate_headers",
]
