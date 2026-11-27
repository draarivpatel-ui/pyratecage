"""pyratecage public API."""

from __future__ import annotations

from .asgi import ASGIRateLimitMiddleware
from .core import (
    CODE,
    DEFAULTS,
    RESULT_CODE,
    RateCage,
    RateCageConfig,
    RateDecision,
    create_rate_limit_key,
    create_rate_limiter,
)
from .errors import RateCageError
from .ip import ParsedCIDR, ParsedIP, extract_client_ip, ip_in_cidr, normalize_ip, parse_cidr, parse_ip_strict
from .linter import LintFinding, lint_rate_limit_config
from .store import AsyncMemoryRateStore, MemoryRateStore
from .wsgi import WSGIRateLimitMiddleware

__version__ = "1.0.0"

__all__ = [
    "ASGIRateLimitMiddleware",
    "AsyncMemoryRateStore",
    "CODE",
    "DEFAULTS",
    "LintFinding",
    "MemoryRateStore",
    "ParsedCIDR",
    "ParsedIP",
    "RESULT_CODE",
    "RateCage",
    "RateCageConfig",
    "RateCageError",
    "RateDecision",
    "WSGIRateLimitMiddleware",
    "__version__",
    "create_rate_limit_key",
    "create_rate_limiter",
    "extract_client_ip",
    "ip_in_cidr",
    "lint_rate_limit_config",
    "normalize_ip",
    "parse_cidr",
    "parse_ip_strict",
]
