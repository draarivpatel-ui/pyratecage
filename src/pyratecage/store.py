"""Memory-bounded synchronous and asynchronous rate-limit stores."""

from __future__ import annotations

import asyncio
import inspect
import math
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Callable, Optional, Tuple

from .errors import RateCageError

CODE_INVALID_INPUT = "ERR_RATECAGE_INVALID_INPUT"
CODE_INVALID_KEY = "ERR_RATECAGE_INVALID_KEY"
CODE_INVALID_OPTIONS = "ERR_RATECAGE_INVALID_OPTIONS"

DEFAULT_MAX_KEYS = 50000
DEFAULT_MAX_KEY_LENGTH = 256
MAX_KEYS_LIMIT = 1000000
MAX_STORE_KEY_LENGTH = 4096
MAX_STORE_TTL_MS = 2592000000

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _fail(code: str, reason: str, *, field: Optional[str] = None, limit: Optional[int] = None, actual: Optional[int] = None) -> None:
    raise RateCageError(code, reason, field=field, limit=limit, actual=actual)


def _invalid_input(reason: str) -> None:
    _fail(CODE_INVALID_INPUT, reason)


def _invalid_options(reason: str, field: str) -> None:
    _fail(CODE_INVALID_OPTIONS, reason, field=field)


def _integer_option(value: object, fallback: int, minimum: int, maximum: int, field: str) -> int:
    if value is None:
        return fallback
    if type(value) is not int or value < minimum or value > maximum:
        _invalid_options(field + " must be an integer in range", field)
    return int(value)


def _utf8_len(value: str) -> Optional[int]:
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError:
        return None


def validate_store_key(key: object, max_key_length: int) -> str:
    if not isinstance(key, str) or not key:
        _fail(CODE_INVALID_KEY, "rate store key must be a non-empty string")
    if _CONTROL_CHARS_RE.search(key):
        _fail(CODE_INVALID_KEY, "rate store key must not contain NUL or control characters")
    actual = _utf8_len(key)
    if actual is None:
        _fail(CODE_INVALID_KEY, "rate store key must be valid UTF-8")
    if actual > max_key_length:
        _fail(CODE_INVALID_KEY, "rate store key exceeds max_key_length", limit=max_key_length, actual=actual)
    return key


class _CrossLoopLockWaiter:
    __slots__ = ("loop", "future", "queued", "woken", "handoff_released")

    def __init__(self, loop: asyncio.AbstractEventLoop, future: asyncio.Future) -> None:
        self.loop = loop
        self.future = future
        self.queued = False
        self.woken = False
        self.handoff_released = False


class _CrossLoopAsyncLock:
    """Loop-independent asyncio mutex used for cross-thread store serialization."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locked = False
        self._waiters = deque()

    @staticmethod
    def _wake(lock: "_CrossLoopAsyncLock", waiter: _CrossLoopLockWaiter) -> None:
        if waiter.future.done():
            lock._release_handoff(waiter)
            return
        waiter.future.set_result(True)

    async def acquire(self) -> None:
        loop = asyncio.get_running_loop()
        with self._guard:
            if not self._locked:
                self._locked = True
                return
        future = loop.create_future()
        waiter = _CrossLoopLockWaiter(loop, future)
        with self._guard:
            if not self._locked:
                self._locked = True
                return
            self._waiters.append(waiter)
            waiter.queued = True
        try:
            await future
        except BaseException:
            with self._guard:
                if waiter.queued:
                    try:
                        self._waiters.remove(waiter)
                    except ValueError:
                        pass
                    waiter.queued = False
            if waiter.woken:
                self._release_handoff(waiter)
            raise

    def _release_handoff(self, waiter: _CrossLoopLockWaiter) -> None:
        with self._guard:
            if waiter.handoff_released:
                return
            waiter.handoff_released = True
        self.release()

    def release(self) -> None:
        with self._guard:
            if not self._locked:
                raise RuntimeError("cross-loop lock released while unlocked")
            while self._waiters:
                waiter = self._waiters.popleft()
                waiter.queued = False
                if waiter.future.done():
                    continue
                waiter.woken = True
                try:
                    waiter.loop.call_soon_threadsafe(self._wake, self, waiter)
                except RuntimeError:
                    waiter.woken = False
                    continue
                return
            self._locked = False

    async def __aenter__(self) -> "_CrossLoopAsyncLock":
        await self.acquire()
        return self

    async def __aexit__(self, exc_type: object, exc: object, traceback: object) -> bool:
        self.release()
        return False


def validate_ttl(ttl_ms: object) -> int:
    if type(ttl_ms) is bool or not isinstance(ttl_ms, (int, float)) or not math.isfinite(ttl_ms) or ttl_ms <= 0 or ttl_ms > MAX_STORE_TTL_MS:
        _invalid_input("store ttl_ms must be a positive finite number within the supported range")
    return int(math.ceil(float(ttl_ms)))


def clone_store_value(value: object) -> object:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, list):
        return list(value)
    if isinstance(value, tuple):
        return tuple(value)
    return value


class MemoryRateStore:
    """Thread-safe O(1) LRU store with a hard key-count bound.

    The injectable clock returns milliseconds. Backward clock movement is
    clamped inside the store so expiry monotonicity cannot be reset by a host
    clock correction.
    """

    def __init__(
        self,
        *,
        max_keys: Optional[int] = None,
        max_key_length: Optional[int] = None,
        now: Optional[Callable[[], float]] = None,
        prune_scan_limit: Optional[int] = None,
    ) -> None:
        self.max_keys = _integer_option(max_keys, DEFAULT_MAX_KEYS, 1, MAX_KEYS_LIMIT, "max_keys")
        self.max_key_length = _integer_option(max_key_length, DEFAULT_MAX_KEY_LENGTH, 32, MAX_STORE_KEY_LENGTH, "max_key_length")
        self.prune_scan_limit = _integer_option(prune_scan_limit, 32, 1, 256, "prune_scan_limit")
        if now is None:
            now = lambda: time.time() * 1000.0
        if not callable(now):
            _invalid_options("now must be a function", "now")
        self._now = now
        self._last_now_ms: Optional[float] = None
        self._entries: "OrderedDict[str, Tuple[object, float]]" = OrderedDict()
        self._lock = threading.RLock()

    @property
    def size(self) -> int:
        with self._lock:
            self._prune_expired_opportunistic_locked()
            return len(self._entries)

    def now_ms(self) -> float:
        with self._lock:
            value = self._now()
            if type(value) is bool or not isinstance(value, (int, float)) or not math.isfinite(value):
                _invalid_input("store clock must return a finite number of milliseconds")
            number = float(value)
            if self._last_now_ms is None or number > self._last_now_ms:
                self._last_now_ms = number
            return float(self._last_now_ms)

    def validate_key(self, key: object) -> str:
        return validate_store_key(key, self.max_key_length)

    @staticmethod
    def _is_expired(record: Tuple[object, float], now: float) -> bool:
        return record[1] <= now

    def _prune_expired_opportunistic_locked(self) -> int:
        now = self.now_ms()
        scanned = 0
        removed = 0
        expired_keys = []
        for key, record in self._entries.items():
            if scanned >= self.prune_scan_limit:
                break
            scanned += 1
            if self._is_expired(record, now):
                expired_keys.append(key)
        for key in expired_keys:
            self._entries.pop(key, None)
            removed += 1
        return removed

    def prune_expired_opportunistic(self) -> int:
        with self._lock:
            return self._prune_expired_opportunistic_locked()

    def prune_expired(self) -> int:
        with self._lock:
            now = self.now_ms()
            expired = [key for key, record in self._entries.items() if self._is_expired(record, now)]
            for key in expired:
                self._entries.pop(key, None)
            return len(expired)

    def _evict_overflow_locked(self) -> int:
        evicted = 0
        while len(self._entries) > self.max_keys:
            self._entries.popitem(last=False)
            evicted += 1
        return evicted

    def evict_overflow(self) -> int:
        with self._lock:
            return self._evict_overflow_locked()

    def get(self, key: object) -> Optional[object]:
        key = self.validate_key(key)
        with self._lock:
            self._prune_expired_opportunistic_locked()
            record = self._entries.get(key)
            if record is None:
                return None
            now = self.now_ms()
            if self._is_expired(record, now):
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return clone_store_value(record[0])

    def set(self, key: object, value: object, ttl_ms: object) -> object:
        key = self.validate_key(key)
        ttl = validate_ttl(ttl_ms)
        if value is None:
            _invalid_input("store value must not be None")
        with self._lock:
            self._prune_expired_opportunistic_locked()
            now = self.now_ms()
            self._entries.pop(key, None)
            self._entries[key] = (clone_store_value(value), now + ttl)
            self._evict_overflow_locked()
            return clone_store_value(value)

    def update(self, key: object, updater: Callable[[Optional[object], float], Optional[object]], ttl_ms: object) -> Optional[object]:
        key = self.validate_key(key)
        if not callable(updater):
            _invalid_input("store updater must be a function")
        ttl = validate_ttl(ttl_ms)
        with self._lock:
            self._prune_expired_opportunistic_locked()
            record = self._entries.get(key)
            now = self.now_ms()
            current: Optional[object] = None
            if record is not None and not self._is_expired(record, now):
                current = clone_store_value(record[0])
            elif record is not None:
                self._entries.pop(key, None)
            updated = updater(clone_store_value(current), now)
            if inspect.isawaitable(updated):
                _invalid_input("synchronous store updater must not return an awaitable")
            if updated is None:
                self._entries.pop(key, None)
                return None
            self._entries.pop(key, None)
            self._entries[key] = (clone_store_value(updated), now + ttl)
            self._evict_overflow_locked()
            return clone_store_value(updated)

    def delete(self, key: object) -> bool:
        key = self.validate_key(key)
        with self._lock:
            return self._entries.pop(key, None) is not None

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def snapshot_keys(self) -> Tuple[str, ...]:
        """Return a diagnostic immutable key ordering snapshot."""

        with self._lock:
            return tuple(self._entries.keys())


class AsyncMemoryRateStore:
    """Async facade over the same bounded LRU semantics.

    Async methods are cancellation-safe for ordinary use. The update path uses
    a loop-independent asyncio lock so callers cannot interleave a
    read-modify-write cycle, even across event loops in different threads.
    """

    def __init__(
        self,
        *,
        max_keys: Optional[int] = None,
        max_key_length: Optional[int] = None,
        now: Optional[Callable[[], float]] = None,
        prune_scan_limit: Optional[int] = None,
    ) -> None:
        self._store = MemoryRateStore(
            max_keys=max_keys,
            max_key_length=max_key_length,
            now=now,
            prune_scan_limit=prune_scan_limit,
        )
        self._update_lock = _CrossLoopAsyncLock()

    @property
    def max_keys(self) -> int:
        return self._store.max_keys

    @property
    def max_key_length(self) -> int:
        return self._store.max_key_length

    @property
    def size(self) -> int:
        return self._store.size

    async def get(self, key: object) -> Optional[object]:
        return self._store.get(key)

    async def set(self, key: object, value: object, ttl_ms: object) -> object:
        return self._store.set(key, value, ttl_ms)

    async def update(self, key: object, updater: Callable[[Optional[object], float], object], ttl_ms: object) -> Optional[object]:
        key = self._store.validate_key(key)
        if not callable(updater):
            _invalid_input("store updater must be a function")
        ttl = validate_ttl(ttl_ms)
        async with self._update_lock:
            current = self._store.get(key)
            now = self._store.now_ms()
            updated = updater(clone_store_value(current), now)
            if inspect.isawaitable(updated):
                updated = await updated
            if updated is None:
                self._store.delete(key)
                return None
            self._store.set(key, updated, ttl)
            return clone_store_value(updated)

    async def delete(self, key: object) -> bool:
        return self._store.delete(key)

    async def clear(self) -> None:
        self._store.clear()

    async def prune_expired(self) -> int:
        return self._store.prune_expired()

    def snapshot_keys(self) -> Tuple[str, ...]:
        return self._store.snapshot_keys()


__all__ = [
    "AsyncMemoryRateStore",
    "DEFAULT_MAX_KEYS",
    "DEFAULT_MAX_KEY_LENGTH",
    "MAX_KEYS_LIMIT",
    "MAX_STORE_KEY_LENGTH",
    "MAX_STORE_TTL_MS",
    "MemoryRateStore",
    "clone_store_value",
    "validate_store_key",
    "validate_ttl",
]
