"""Deterministic rate-limit algorithms and collision-safe key construction."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import math
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Tuple

from .errors import RateCageError
from .store import (
    DEFAULT_MAX_KEYS,
    DEFAULT_MAX_KEY_LENGTH,
    MAX_KEYS_LIMIT,
    MAX_STORE_KEY_LENGTH,
    MAX_STORE_TTL_MS,
    MemoryRateStore,
)

CODE = MappingProxyType(
    {
        "INVALID_INPUT": "ERR_RATECAGE_INVALID_INPUT",
        "INVALID_OPTIONS": "ERR_RATECAGE_INVALID_OPTIONS",
        "INVALID_IP": "ERR_RATECAGE_INVALID_IP",
        "INVALID_CIDR": "ERR_RATECAGE_INVALID_CIDR",
        "INVALID_KEY": "ERR_RATECAGE_INVALID_KEY",
        "INVALID_COST": "ERR_RATECAGE_INVALID_COST",
        "INVALID_STATE": "ERR_RATECAGE_INVALID_STATE",
        "INVALID_CONFIG": "ERR_RATECAGE_INVALID_CONFIG",
        "STORE_ERROR": "ERR_RATECAGE_STORE_ERROR",
    }
)

RESULT_CODE = MappingProxyType(
    {
        "OK": "OK",
        "RATE_LIMITED": "RATE_LIMITED",
        "COST_EXCEEDS_LIMIT": "COST_EXCEEDS_LIMIT",
        "STORE_ERROR": "STORE_ERROR",
        "INVALID_INPUT": "INVALID_INPUT",
    }
)

DEFAULTS = MappingProxyType(
    {
        "algorithm": "sliding-window",
        "limit": 60,
        "window_ms": 60000,
        "namespace": "ratecage",
        "max_keys": DEFAULT_MAX_KEYS,
        "max_key_length": DEFAULT_MAX_KEY_LENGTH,
        "trusted_proxies": (),
        "max_forwarded_hops": 16,
        "max_forwarded_header_bytes": 2048,
        "ipv6_prefix": 64,
        "cost": 1,
        "on_store_error": "deny",
    }
)

MAX_LIMIT = 1000000000
MAX_COST = 1000000
MAX_WINDOW_MS = 604800000
MAX_RAW_KEY_BYTES = 65536
MAX_NAMESPACE_LENGTH = 32
EPSILON = 1e-9

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_NAMESPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_UNSET = object()


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    limit: int
    remaining: int
    reset_seconds: int
    reset_at_ms: int
    retry_after_seconds: int
    key: str
    headers: Mapping[str, str]
    reason: str
    code: str


@dataclass(frozen=True)
class RateCageConfig:
    algorithm: str
    limit: int
    reported_limit: int
    window_ms: int
    capacity: int
    refill_per_second: float
    cost: int
    namespace: str
    store: object
    now: Callable[[], float]
    on_store_error: str
    legacy_headers: bool
    include_headers: bool
    max_key_length: int


def _fail(code: str, reason: str, *, field: Optional[str] = None, limit: Optional[int] = None, actual: Optional[int] = None) -> None:
    raise RateCageError(code, reason, field=field, limit=limit, actual=actual)


def _invalid_input(reason: str) -> None:
    _fail(CODE["INVALID_INPUT"], reason)


def _invalid_options(reason: str, field: str) -> None:
    _fail(CODE["INVALID_OPTIONS"], reason, field=field)


def _invalid_key(reason: str, *, limit: Optional[int] = None, actual: Optional[int] = None) -> None:
    _fail(CODE["INVALID_KEY"], reason, limit=limit, actual=actual)


def _utf8_len(value: str) -> int:
    return len(value.encode("utf-8"))


def _options_dict(options: object, kwargs: Mapping[str, object], allowed: Tuple[str, ...], label: str) -> Dict[str, object]:
    if options is None:
        output: Dict[str, object] = {}
    elif isinstance(options, Mapping):
        output = dict(options)
    else:
        _invalid_input(label + " must be a mapping")
    for key, value in kwargs.items():
        output[key] = value
    for key in output:
        if key not in allowed:
            _invalid_options(label + " contain an unknown key", key)
    return output


def _integer_value(value: object, fallback: int, minimum: int, maximum: int, field: str) -> int:
    if value is _UNSET or value is None:
        return fallback
    if type(value) is not int or value < minimum or value > maximum:
        _invalid_options(field + " must be an integer in range", field)
    return int(value)


def _finite_number_value(value: object, fallback: float, minimum: float, maximum: float, field: str) -> float:
    if value is _UNSET or value is None:
        return fallback
    if type(value) is bool or not isinstance(value, (int, float)) or not math.isfinite(value) or value < minimum or value > maximum:
        _invalid_options(field + " must be a finite number in range", field)
    return float(value)


def _boolean_value(value: object, fallback: bool, field: str) -> bool:
    if value is _UNSET or value is None:
        return fallback
    if type(value) is not bool:
        _invalid_options(field + " must be a boolean", field)
    return bool(value)


def _function_value(value: object, fallback: Optional[Callable], field: str) -> Optional[Callable]:
    if value is _UNSET or value is None:
        return fallback
    if not callable(value):
        _invalid_options(field + " must be a function", field)
    return value


def validate_cost(value: object, fallback: int, field: str = "cost") -> int:
    if value is _UNSET:
        return fallback
    if type(value) is not int or value < 1 or value > MAX_COST:
        _fail(
            CODE["INVALID_COST"],
            field + " must be a positive integer within the supported cost bound",
            field=field,
            limit=MAX_COST,
        )
    return int(value)


def validate_namespace(value: object) -> str:
    if value is _UNSET or value is None:
        return str(DEFAULTS["namespace"])
    if not isinstance(value, str) or len(value) > MAX_NAMESPACE_LENGTH or not _NAMESPACE_RE.match(value):
        _invalid_options("namespace must be 1 to 32 ASCII letters, digits, dot, underscore or hyphen characters", "namespace")
    return value


def validate_user_key(key: object) -> str:
    if not isinstance(key, str) or not key:
        _invalid_key("rate limit key must be a non-empty string")
    if _CONTROL_CHARS_RE.search(key):
        _invalid_key("rate limit key must not contain NUL or control characters")
    actual = _utf8_len(key)
    if actual > MAX_RAW_KEY_BYTES:
        _invalid_key("rate limit key exceeds the maximum raw key size", limit=MAX_RAW_KEY_BYTES, actual=actual)
    return key


def create_rate_limit_key(namespace: object, key: object, max_key_length: object = DEFAULT_MAX_KEY_LENGTH) -> str:
    """Create a bounded, collision-resistant storage key.

    User input beginning with the reserved sha256: marker is always rehashed.
    An attacker therefore cannot type a literal digest key and collide with the
    bucket assigned to another oversized key.
    """

    valid_namespace = validate_namespace(namespace)
    valid_key = validate_user_key(key)
    if type(max_key_length) is not int or max_key_length < 32 or max_key_length > MAX_STORE_KEY_LENGTH:
        _invalid_input("max_key_length must be an integer in range")
    direct_bytes = _utf8_len(valid_namespace) + 1 + _utf8_len(valid_key)
    if not valid_key.startswith("sha256:") and direct_bytes <= max_key_length:
        return valid_namespace + ":" + valid_key
    digest = hashlib.sha256(valid_key.encode("utf-8")).hexdigest()
    hashed = valid_namespace + ":sha256:" + digest
    if _utf8_len(hashed) > max_key_length:
        _invalid_key("max_key_length is too small for a collision-resistant namespaced key")
    return hashed


def _validate_store(store: object) -> object:
    if store is None or not callable(getattr(store, "get", None)) or not callable(getattr(store, "set", None)):
        _invalid_options("store must provide get and set functions", "store")
    update = getattr(store, "update", None)
    if update is not None and not callable(update):
        _invalid_options("store update must be a function when present", "store")
    return store


def _require_finite_number(value: object, field: str) -> float:
    if type(value) is bool or not isinstance(value, (int, float)) or not math.isfinite(value):
        _fail(CODE["INVALID_STATE"], "stored rate state is corrupt", field=field)
    return float(value)


def _clone_state(value: object) -> Optional[Dict[str, object]]:
    if value is None:
        return None
    if not isinstance(value, dict):
        _fail(CODE["INVALID_STATE"], "stored rate state is corrupt")
    return dict(value)


def _validate_fixed_state(value: object) -> Optional[Dict[str, object]]:
    state = _clone_state(value)
    if state is None:
        return None
    if state.get("v") != 1:
        _fail(CODE["INVALID_STATE"], "stored fixed-window state is corrupt")
    _require_finite_number(state.get("w"), "w")
    _require_finite_number(state.get("c"), "c")
    if float(state["c"]) < 0:
        _fail(CODE["INVALID_STATE"], "stored fixed-window count is corrupt")
    return state


def _validate_sliding_state(value: object) -> Optional[Dict[str, object]]:
    state = _clone_state(value)
    if state is None:
        return None
    if state.get("v") != 1:
        _fail(CODE["INVALID_STATE"], "stored sliding-window state is corrupt")
    for field in ("w", "p", "c"):
        _require_finite_number(state.get(field), field)
    if float(state["p"]) < 0 or float(state["c"]) < 0:
        _fail(CODE["INVALID_STATE"], "stored sliding-window counts are corrupt")
    return state


def _validate_bucket_state(value: object) -> Optional[Dict[str, object]]:
    state = _clone_state(value)
    if state is None:
        return None
    if state.get("v") != 1:
        _fail(CODE["INVALID_STATE"], "stored token-bucket state is corrupt")
    for field in ("t", "u"):
        _require_finite_number(state.get(field), field)
    if float(state["t"]) < 0:
        _fail(CODE["INVALID_STATE"], "stored token count is corrupt")
    return state


def _aligned_window_start(now: float, window_ms: int) -> float:
    return math.floor(now / window_ms) * window_ms


def _rotate_sliding_state(state: Optional[Dict[str, object]], now: float, window_ms: int) -> Dict[str, object]:
    if state is None:
        return {"v": 1, "w": float(_aligned_window_start(now, window_ms)), "p": 0.0, "c": 0.0}
    copied = dict(state)
    window_start = float(copied["w"])
    if now < window_start:
        return copied
    elapsed = now - window_start
    if elapsed < window_ms:
        return copied
    if elapsed < window_ms * 2:
        return {"v": 1, "w": window_start + window_ms, "p": float(copied["c"]), "c": 0.0}
    return {"v": 1, "w": float(_aligned_window_start(now, window_ms)), "p": 0.0, "c": 0.0}


def _sliding_effective_count(state: Mapping[str, object], now: float, window_ms: int) -> float:
    progress = min(1.0, max(0.0, (now - float(state["w"])) / window_ms))
    return float(state["p"]) * (1.0 - progress) + float(state["c"])


def _project_sliding_count(state: Mapping[str, object], at: float, window_ms: int) -> float:
    rotated = _rotate_sliding_state(dict(state), at, window_ms)
    return _sliding_effective_count(rotated, at, window_ms)


def _sliding_retry_ms(state: Mapping[str, object], now: float, window_ms: int, limit: int, cost: int) -> int:
    if cost > limit:
        return 1
    low = 0.0
    high = float(window_ms * 2 + 1)
    for _ in range(56):
        middle = (low + high) / 2.0
        projected = _project_sliding_count(state, now + middle, window_ms)
        if projected + cost <= limit + EPSILON:
            high = middle
        else:
            low = middle
    return max(1, int(math.ceil(high)))


def _compute_fixed_window(current: object, now: float, config: RateCageConfig, cost: int, consume: bool) -> Dict[str, object]:
    state = _validate_fixed_state(current)
    if state is None or now >= float(state["w"]) + config.window_ms:
        state = {"v": 1, "w": float(_aligned_window_start(now, config.window_ms)), "c": 0.0}
    cost_exceeded = cost > config.limit
    allowed = not cost_exceeded and float(state["c"]) + cost <= config.limit
    if allowed and consume:
        state["c"] = float(state["c"]) + cost
    reset_at_ms = float(state["w"]) + config.window_ms
    return {
        "state": state,
        "allowed": allowed,
        "reason": "cost-exceeds-limit" if cost_exceeded else ("ok" if allowed else "rate-limited"),
        "remaining": max(0, config.limit - int(float(state["c"]))) if allowed else 0,
        "reset_at_ms": reset_at_ms,
        "retry_after_ms": 0 if allowed else max(1, int(math.ceil(reset_at_ms - now))),
    }


def _compute_sliding_window(current: object, now: float, config: RateCageConfig, cost: int, consume: bool) -> Dict[str, object]:
    validated = _validate_sliding_state(current)
    state = _rotate_sliding_state(validated, now, config.window_ms)
    effective_before = _sliding_effective_count(state, now, config.window_ms)
    cost_exceeded = cost > config.limit
    allowed = not cost_exceeded and effective_before + cost <= config.limit + EPSILON
    if allowed and consume:
        state["c"] = float(state["c"]) + cost
    effective_after = _sliding_effective_count(state, now, config.window_ms)
    return {
        "state": state,
        "allowed": allowed,
        "reason": "cost-exceeds-limit" if cost_exceeded else ("ok" if allowed else "rate-limited"),
        "remaining": max(0, int(math.floor(config.limit - effective_after))) if allowed else 0,
        "reset_at_ms": float(state["w"]) + config.window_ms,
        "retry_after_ms": 0 if allowed else _sliding_retry_ms(state, now, config.window_ms, config.limit, cost),
    }


def _snap_token_precision(tokens: float) -> float:
    nearest = round(tokens)
    if abs(tokens - nearest) <= EPSILON:
        return float(nearest)
    return tokens


def _compute_token_bucket(current: object, now: float, config: RateCageConfig, cost: int, consume: bool) -> Dict[str, object]:
    state = _validate_bucket_state(current)
    if state is None:
        state = {"v": 1, "t": float(config.capacity), "u": float(now)}
    elapsed = max(0.0, now - float(state["u"]))
    refill = elapsed * config.refill_per_second / 1000.0
    tokens = _snap_token_precision(min(float(config.capacity), float(state["t"]) + refill))
    if config.capacity - tokens < EPSILON:
        tokens = float(config.capacity)
    cost_exceeded = cost > config.capacity
    allowed = not cost_exceeded and tokens + EPSILON >= cost
    if allowed and consume:
        tokens = _snap_token_precision(max(0.0, tokens - cost))
    updated_state = {"v": 1, "t": tokens, "u": max(float(now), float(state["u"]))}
    if cost_exceeded:
        retry_after_ms = 1
    elif allowed:
        retry_after_ms = 0
    else:
        retry_after_ms = max(1, int(math.ceil(((cost - tokens) / config.refill_per_second) * 1000.0)))
    missing = max(0.0, float(config.capacity) - tokens)
    reset_at_ms = now if missing == 0 else now + math.ceil((missing / config.refill_per_second) * 1000.0)
    return {
        "state": updated_state,
        "allowed": allowed,
        "reason": "cost-exceeds-limit" if cost_exceeded else ("ok" if allowed else "rate-limited"),
        "remaining": max(0, int(math.floor(tokens))),
        "reset_at_ms": reset_at_ms,
        "retry_after_ms": retry_after_ms,
    }


def _compute_rate_state(current: object, now: float, config: RateCageConfig, cost: int, consume: bool) -> Dict[str, object]:
    if config.algorithm == "fixed-window":
        return _compute_fixed_window(current, now, config, cost, consume)
    if config.algorithm == "token-bucket":
        return _compute_token_bucket(current, now, config, cost, consume)
    return _compute_sliding_window(current, now, config, cost, consume)


def _policy_window_seconds(config: RateCageConfig) -> int:
    if config.algorithm == "token-bucket":
        return max(1, int(math.ceil(config.capacity / config.refill_per_second)))
    return max(1, int(math.ceil(config.window_ms / 1000.0)))


def _build_rate_headers(parts: Mapping[str, object], config: RateCageConfig) -> Mapping[str, str]:
    if not config.include_headers:
        return MappingProxyType({})
    headers: Dict[str, str] = {}
    window_seconds = _policy_window_seconds(config)
    headers["RateLimit-Policy"] = str(parts["limit"]) + ";w=" + str(window_seconds)
    headers["RateLimit"] = (
        "limit="
        + str(parts["limit"])
        + ", remaining="
        + str(parts["remaining"])
        + ", reset="
        + str(parts["reset_seconds"])
    )
    if config.legacy_headers:
        headers["X-RateLimit-Limit"] = str(parts["limit"])
        headers["X-RateLimit-Remaining"] = str(parts["remaining"])
        headers["X-RateLimit-Reset"] = str(int(math.ceil(float(parts["reset_at_ms"]) / 1000.0)))
    if not bool(parts["allowed"]):
        headers["Retry-After"] = str(parts["retry_after_seconds"])
    return MappingProxyType(headers)


def _freeze_rate_decision(parts: Mapping[str, object], config: RateCageConfig) -> RateDecision:
    now = float(parts["now"])
    reset_at_ms = int(math.ceil(float(parts["reset_at_ms"])))
    retry_after_seconds = 0 if bool(parts["allowed"]) else max(1, int(math.ceil(float(parts["retry_after_seconds"]))))
    reset_seconds = max(0, int(math.ceil((reset_at_ms - now) / 1000.0)))
    header_parts = {
        "allowed": bool(parts["allowed"]),
        "limit": int(parts["limit"]),
        "remaining": max(0, int(math.floor(float(parts["remaining"])))),
        "reset_seconds": reset_seconds,
        "reset_at_ms": reset_at_ms,
        "retry_after_seconds": retry_after_seconds,
    }
    headers = _build_rate_headers(header_parts, config)
    return RateDecision(
        allowed=bool(parts["allowed"]),
        limit=int(parts["limit"]),
        remaining=max(0, int(math.floor(float(parts["remaining"])))),
        reset_seconds=reset_seconds,
        reset_at_ms=reset_at_ms,
        retry_after_seconds=retry_after_seconds,
        key=str(parts["key"]),
        headers=headers,
        reason=str(parts["reason"]),
        code=str(parts["code"]),
    )


def _result_code_for(reason: str) -> str:
    if reason == "ok":
        return str(RESULT_CODE["OK"])
    if reason == "cost-exceeds-limit":
        return str(RESULT_CODE["COST_EXCEEDS_LIMIT"])
    if reason == "store-error":
        return str(RESULT_CODE["STORE_ERROR"])
    return str(RESULT_CODE["RATE_LIMITED"])


def _validate_now_value(value: object) -> float:
    if type(value) is bool or not isinstance(value, (int, float)) or not math.isfinite(value):
        _invalid_input("now clock must return a finite number of milliseconds")
    return float(value)


_RATE_OPTION_KEYS = (
    "algorithm",
    "limit",
    "window_ms",
    "capacity",
    "refill_per_second",
    "cost",
    "namespace",
    "store",
    "now",
    "on_store_error",
    "legacy_headers",
    "include_headers",
    "max_key_length",
)


def validate_rate_options(options: object = None, **kwargs: object) -> RateCageConfig:
    opts = _options_dict(options, kwargs, _RATE_OPTION_KEYS, "rate limiter options")
    algorithm = opts.get("algorithm", DEFAULTS["algorithm"])
    if algorithm not in ("sliding-window", "fixed-window", "token-bucket"):
        _invalid_options("algorithm must be sliding-window, fixed-window or token-bucket", "algorithm")
    limit = _integer_value(opts.get("limit", _UNSET), int(DEFAULTS["limit"]), 1, MAX_LIMIT, "limit")
    window_ms = _integer_value(opts.get("window_ms", _UNSET), int(DEFAULTS["window_ms"]), 1, MAX_WINDOW_MS, "window_ms")
    capacity = _integer_value(opts.get("capacity", _UNSET), limit, 1, MAX_LIMIT, "capacity")
    default_refill = capacity / (window_ms / 1000.0)
    refill_per_second = _finite_number_value(
        opts.get("refill_per_second", _UNSET),
        default_refill,
        0.000001,
        1000000.0,
        "refill_per_second",
    )
    cost = validate_cost(opts.get("cost", _UNSET), int(DEFAULTS["cost"]), "cost")
    namespace = validate_namespace(opts.get("namespace", _UNSET))
    now = _function_value(opts.get("now", _UNSET), lambda: time.time() * 1000.0, "now")
    on_store_error = opts.get("on_store_error", DEFAULTS["on_store_error"])
    if on_store_error not in ("deny", "allow"):
        _invalid_options("on_store_error must be deny or allow", "on_store_error")
    legacy_headers = _boolean_value(opts.get("legacy_headers", _UNSET), True, "legacy_headers")
    include_headers = _boolean_value(opts.get("include_headers", _UNSET), True, "include_headers")
    max_key_length = _integer_value(opts.get("max_key_length", _UNSET), int(DEFAULTS["max_key_length"]), 104, MAX_STORE_KEY_LENGTH, "max_key_length")
    raw_store = opts.get("store", _UNSET)
    if raw_store is _UNSET or raw_store is None:
        store = MemoryRateStore(now=now)
    else:
        store = _validate_store(raw_store)
    config_limit = capacity if algorithm == "token-bucket" else limit
    return RateCageConfig(
        algorithm=str(algorithm),
        limit=config_limit,
        reported_limit=config_limit,
        window_ms=window_ms,
        capacity=capacity,
        refill_per_second=refill_per_second,
        cost=cost,
        namespace=namespace,
        store=store,
        now=now,  # type: ignore[arg-type]
        on_store_error=str(on_store_error),
        legacy_headers=legacy_headers,
        include_headers=include_headers,
        max_key_length=max_key_length,
    )


def _ttl_for_config(config: RateCageConfig) -> int:
    if config.algorithm == "token-bucket":
        refill_ms = int(math.ceil((config.capacity / config.refill_per_second) * 1000.0))
        return min(MAX_STORE_TTL_MS, max(1000, refill_ms * 2))
    return min(MAX_STORE_TTL_MS, config.window_ms * 2 + 1000)


async def _maybe_await(value: object) -> object:
    if inspect.isawaitable(value):
        return await value
    return value


class RateCage:
    """A deterministic rate limiter with fail-closed store error handling."""

    def __init__(self, options: object = None, **kwargs: object) -> None:
        self.config = validate_rate_options(options, **kwargs)
        self._locks_guard = threading.Lock()
        self._key_locks: Dict[str, Tuple[threading.Lock, int]] = {}
        self._async_locks_guard = threading.Lock()
        self._async_loop_locks: Dict[asyncio.AbstractEventLoop, asyncio.Lock] = {}

    @contextmanager
    def _key_lock(self, key: str) -> Iterator[None]:
        with self._locks_guard:
            entry = self._key_locks.get(key)
            if entry is None:
                lock = threading.Lock()
                self._key_locks[key] = (lock, 1)
            else:
                lock, count = entry
                self._key_locks[key] = (lock, count + 1)
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
            with self._locks_guard:
                current_lock, count = self._key_locks[key]
                if count <= 1:
                    del self._key_locks[key]
                else:
                    self._key_locks[key] = (current_lock, count - 1)

    def _async_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._async_locks_guard:
            lock = self._async_loop_locks.get(loop)
            if lock is None:
                lock = asyncio.Lock()
                self._async_loop_locks[loop] = lock
            return lock

    def _read_and_compute(self, storage_key: str, cost: int, consume: bool) -> Tuple[Dict[str, object], float]:
        now = _validate_now_value(self.config.now())
        computed: Optional[Dict[str, object]] = None

        def compute(current: object, _store_now: object = None) -> object:
            nonlocal computed
            computed = _compute_rate_state(current, now, self.config, cost, consume)
            return computed["state"]

        store = self.config.store
        if consume:
            update = getattr(store, "update", None)
            if callable(update):
                update(storage_key, compute, _ttl_for_config(self.config))
            else:
                with self._key_lock(storage_key):
                    current = store.get(storage_key)
                    next_state = compute(current)
                    store.set(storage_key, next_state, _ttl_for_config(self.config))
        else:
            current = store.get(storage_key)
            compute(current)
        if computed is None:
            _fail(CODE["STORE_ERROR"], "rate store did not run the state updater")
        return computed, now

    async def _read_and_compute_async(self, storage_key: str, cost: int, consume: bool) -> Tuple[Dict[str, object], float]:
        now = _validate_now_value(self.config.now())
        computed: Optional[Dict[str, object]] = None

        def compute(current: object, _store_now: object = None) -> object:
            nonlocal computed
            computed = _compute_rate_state(current, now, self.config, cost, consume)
            return computed["state"]

        store = self.config.store
        if consume:
            update = getattr(store, "update", None)
            if callable(update):
                await _maybe_await(update(storage_key, compute, _ttl_for_config(self.config)))
            else:
                lock = self._async_lock()
                async with lock:
                    current = await _maybe_await(store.get(storage_key))
                    next_state = compute(current)
                    await _maybe_await(store.set(storage_key, next_state, _ttl_for_config(self.config)))
        else:
            current = await _maybe_await(store.get(storage_key))
            compute(current)
        if computed is None:
            _fail(CODE["STORE_ERROR"], "rate store did not run the state updater")
        return computed, now

    def _request_cost(self, cost: object) -> int:
        return validate_cost(cost, self.config.cost, "cost")

    def _decision_from_computed(self, computed: Mapping[str, object], now: float, storage_key: str) -> RateDecision:
        reason = str(computed["reason"])
        return _freeze_rate_decision(
            {
                "allowed": bool(computed["allowed"]),
                "limit": self.config.reported_limit,
                "remaining": computed["remaining"],
                "reset_at_ms": computed["reset_at_ms"],
                "retry_after_seconds": float(computed["retry_after_ms"]) / 1000.0,
                "key": storage_key,
                "reason": reason,
                "code": _result_code_for(reason),
                "now": now,
            },
            self.config,
        )

    def _store_error_decision(self, storage_key: str, cost: int) -> RateDecision:
        now = _validate_now_value(self.config.now())
        allowed = self.config.on_store_error == "allow"
        window = min(self.config.window_ms, 3600000)
        reset_at_ms = now + window
        return _freeze_rate_decision(
            {
                "allowed": allowed,
                "limit": self.config.reported_limit,
                "remaining": max(0, self.config.reported_limit - cost) if allowed else 0,
                "reset_at_ms": reset_at_ms,
                "retry_after_seconds": max(1, int(math.ceil(window / 1000.0))),
                "key": storage_key,
                "reason": "store-error",
                "code": RESULT_CODE["STORE_ERROR"],
                "now": now,
            },
            self.config,
        )

    def _evaluate(self, key: object, cost: object, consume: bool) -> RateDecision:
        valid_key = validate_user_key(key)
        request_cost = self._request_cost(cost)
        storage_key = create_rate_limit_key(self.config.namespace, valid_key, self.config.max_key_length)
        try:
            computed, now = self._read_and_compute(storage_key, request_cost, consume)
            return self._decision_from_computed(computed, now, storage_key)
        except Exception:
            return self._store_error_decision(storage_key, request_cost)

    async def _evaluate_async(self, key: object, cost: object, consume: bool) -> RateDecision:
        valid_key = validate_user_key(key)
        request_cost = self._request_cost(cost)
        storage_key = create_rate_limit_key(self.config.namespace, valid_key, self.config.max_key_length)
        try:
            computed, now = await self._read_and_compute_async(storage_key, request_cost, consume)
            return self._decision_from_computed(computed, now, storage_key)
        except Exception:
            return self._store_error_decision(storage_key, request_cost)

    def consume(self, key: object, cost: object = _UNSET) -> RateDecision:
        """Consume cost from a key and return a frozen decision."""

        return self._evaluate(key, cost, True)

    def check(self, key: object, cost: object = _UNSET) -> RateDecision:
        """Alias for consume, matching common rate-limiter terminology."""

        return self.consume(key, cost)

    def peek(self, key: object, cost: object = _UNSET) -> RateDecision:
        """Evaluate a key without consuming capacity or mutating state."""

        return self._evaluate(key, cost, False)

    async def aconsume(self, key: object, cost: object = _UNSET) -> RateDecision:
        return await self._evaluate_async(key, cost, True)

    async def acheck(self, key: object, cost: object = _UNSET) -> RateDecision:
        return await self.aconsume(key, cost)

    async def apeek(self, key: object, cost: object = _UNSET) -> RateDecision:
        return await self._evaluate_async(key, cost, False)


def create_rate_limiter(options: object = None, **kwargs: object) -> RateCage:
    """Create a production-ready rate limiter."""

    return RateCage(options, **kwargs)


__all__ = [
    "CODE",
    "DEFAULTS",
    "EPSILON",
    "MAX_COST",
    "MAX_LIMIT",
    "MAX_RAW_KEY_BYTES",
    "MAX_WINDOW_MS",
    "RESULT_CODE",
    "RateCage",
    "RateCageConfig",
    "RateDecision",
    "create_rate_limit_key",
    "create_rate_limiter",
    "validate_cost",
    "validate_namespace",
    "validate_rate_options",
    "validate_user_key",
]
