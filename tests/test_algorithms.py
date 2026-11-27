"""Sliding-window, fixed-window, token-bucket, keying, and failure-policy tests."""

from __future__ import annotations

import asyncio
import dataclasses
import hashlib
import sys
import threading
import unittest

from pyratecage import MemoryRateStore, RateCageError, create_rate_limit_key, create_rate_limiter

from _support import ManualClock, add_matrix_tests

INVALID_COSTS = [
    True,
    False,
    0,
    -1,
    -100,
    1.0,
    2.5,
    float("nan"),
    float("inf"),
    float("-inf"),
    "1",
    "cost",
    [],
    {},
    object(),
    None,
    1000001,
]

VALID_COSTS = [1, 2, 3, 10, 100, 1000, 999999, 1000000]

INVALID_LIMITER_OPTIONS = [
    {"algorithm": "bad"},
    {"algorithm": ""},
    {"algorithm": None},
    {"limit": 0},
    {"limit": -1},
    {"limit": 1.0},
    {"limit": True},
    {"limit": 1000000001},
    {"window_ms": 0},
    {"window_ms": -1},
    {"window_ms": 1.0},
    {"window_ms": True},
    {"window_ms": 604800001},
    {"capacity": 0},
    {"capacity": 1.0},
    {"capacity": True},
    {"refill_per_second": 0},
    {"refill_per_second": -1},
    {"refill_per_second": float("nan")},
    {"refill_per_second": float("inf")},
    {"refill_per_second": True},
    {"namespace": ""},
    {"namespace": "bad namespace"},
    {"namespace": "-bad"},
    {"namespace": "a" * 33},
    {"namespace": "bad/slash"},
    {"on_store_error": "open"},
    {"on_store_error": True},
    {"legacy_headers": 1},
    {"legacy_headers": "true"},
    {"include_headers": 0},
    {"include_headers": "false"},
    {"max_key_length": 103},
    {"max_key_length": 4097},
    {"max_key_length": 104.0},
    {"now": 1},
    {"store": object()},
    {"unknown": True},
]

INVALID_RATE_KEYS = [
    "",
    None,
    0,
    1,
    True,
    False,
    [],
    {},
    "key\x00",
    "key\n",
    "key\r",
    "key\x7f",
]

CORRUPT_SLIDING_STATES = [
    {"v": 2, "w": 0, "p": 0, "c": 0},
    {"v": 1, "w": "0", "p": 0, "c": 0},
    {"v": 1, "w": 0, "p": -1, "c": 0},
    {"v": 1, "w": 0, "p": 0, "c": -1},
    {"v": 1, "w": 0, "p": float("nan"), "c": 0},
    {"v": 1, "w": 0, "p": 0, "c": float("inf")},
    "corrupt",
    [],
    1,
]

CORRUPT_FIXED_STATES = [
    {"v": 2, "w": 0, "c": 0},
    {"v": 1, "w": "0", "c": 0},
    {"v": 1, "w": 0, "c": -1},
    {"v": 1, "w": 0, "c": float("nan")},
    "corrupt",
]

CORRUPT_BUCKET_STATES = [
    {"v": 2, "t": 0, "u": 0},
    {"v": 1, "t": -1, "u": 0},
    {"v": 1, "t": float("nan"), "u": 0},
    {"v": 1, "t": 0, "u": "0"},
    "corrupt",
]


class BrokenStore:
    def get(self, key):
        raise RuntimeError("store down")

    def set(self, key, value, ttl_ms):
        raise RuntimeError("store down")


class DictStore:
    def __init__(self):
        self.data = {}

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value, ttl_ms):
        self.data[key] = value
        return value


def make_limiter(clock, **overrides):
    options = {"limit": 2, "window_ms": 1000, "now": clock}
    options.update(overrides)
    return create_rate_limiter(options)


class TestInvalidCosts(unittest.TestCase):
    def check_cost(self, case):
        limiter = create_rate_limiter(limit=10, now=ManualClock())
        with self.assertRaises(RateCageError) as caught:
            limiter.consume("key", cost=case)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_COST")
        with self.assertRaises(RateCageError):
            limiter.peek("key", cost=case)


add_matrix_tests(TestInvalidCosts, "invalid_cost", INVALID_COSTS, TestInvalidCosts.check_cost)


class TestValidCosts(unittest.TestCase):
    def check_cost(self, case):
        clock = ManualClock()
        limiter = create_rate_limiter(limit=1000000, window_ms=1000, now=clock)
        decision = limiter.consume("key-" + str(case), cost=case)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 1000000 - case)


add_matrix_tests(TestValidCosts, "valid_cost", VALID_COSTS, TestValidCosts.check_cost)


class TestInvalidLimiterOptions(unittest.TestCase):
    def check_option(self, case):
        with self.assertRaises(RateCageError):
            create_rate_limiter(case)


add_matrix_tests(TestInvalidLimiterOptions, "invalid_limiter_option", INVALID_LIMITER_OPTIONS, TestInvalidLimiterOptions.check_option)


class TestInvalidRateKeys(unittest.TestCase):
    def check_key(self, case):
        limiter = create_rate_limiter(now=ManualClock())
        with self.assertRaises(RateCageError):
            limiter.consume(case)
        with self.assertRaises(RateCageError):
            limiter.peek(case)


add_matrix_tests(TestInvalidRateKeys, "invalid_rate_key", INVALID_RATE_KEYS, TestInvalidRateKeys.check_key)


class TestCorruptSlidingState(unittest.TestCase):
    def check_state(self, case):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        store.set("ratecage:key", case, 10000)
        limiter = create_rate_limiter(limit=2, window_ms=1000, now=clock, store=store)
        decision = limiter.consume("key")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "store-error")
        self.assertEqual(decision.code, "STORE_ERROR")


add_matrix_tests(TestCorruptSlidingState, "corrupt_sliding", CORRUPT_SLIDING_STATES, TestCorruptSlidingState.check_state)


class TestCorruptFixedState(unittest.TestCase):
    def check_state(self, case):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        store.set("ratecage:key", case, 10000)
        limiter = create_rate_limiter(algorithm="fixed-window", limit=2, window_ms=1000, now=clock, store=store)
        self.assertEqual(limiter.consume("key").reason, "store-error")


add_matrix_tests(TestCorruptFixedState, "corrupt_fixed", CORRUPT_FIXED_STATES, TestCorruptFixedState.check_state)


class TestCorruptBucketState(unittest.TestCase):
    def check_state(self, case):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        store.set("ratecage:key", case, 10000)
        limiter = create_rate_limiter(algorithm="token-bucket", capacity=2, refill_per_second=1, now=clock, store=store)
        self.assertEqual(limiter.consume("key").reason, "store-error")


add_matrix_tests(TestCorruptBucketState, "corrupt_bucket", CORRUPT_BUCKET_STATES, TestCorruptBucketState.check_state)


class TestSlidingWindow(unittest.TestCase):
    def test_basic_limit_and_retry_headers(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        first = limiter.consume("key")
        second = limiter.consume("key")
        third = limiter.consume("key")
        self.assertTrue(first.allowed)
        self.assertTrue(second.allowed)
        self.assertFalse(third.allowed)
        self.assertEqual(third.remaining, 0)
        self.assertGreaterEqual(third.retry_after_seconds, 1)
        self.assertIn("Retry-After", third.headers)
        self.assertEqual(third.code, "RATE_LIMITED")

    def test_weighted_previous_window_delays_reset(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        limiter.consume("key")
        limiter.consume("key")
        clock.set(999)
        self.assertFalse(limiter.consume("key").allowed)
        clock.set(1500)
        self.assertTrue(limiter.consume("key").allowed)

    def test_exact_boundary_still_counts_previous_window(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        limiter.consume("key")
        limiter.consume("key")
        clock.set(1000)
        self.assertFalse(limiter.consume("key").allowed)

    def test_old_state_expires_after_two_windows(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        limiter.consume("key")
        limiter.consume("key")
        clock.set(2000)
        decision = limiter.consume("key")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 1)

    def test_backward_clock_does_not_create_capacity(self):
        clock = ManualClock(1000)
        limiter = make_limiter(clock)
        limiter.consume("key")
        limiter.consume("key")
        clock.set(0)
        self.assertFalse(limiter.consume("key").allowed)

    def test_cost_equal_limit_consumes_bucket(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        decision = limiter.consume("key", cost=2)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.remaining, 0)
        self.assertFalse(limiter.consume("key").allowed)

    def test_cost_exceeds_limit_does_not_consume(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        denied = limiter.consume("key", cost=3)
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, "cost-exceeds-limit")
        self.assertEqual(denied.code, "COST_EXCEEDS_LIMIT")
        self.assertEqual(denied.retry_after_seconds, 1)
        self.assertTrue(limiter.consume("key").allowed)

    def test_peek_does_not_mutate(self):
        clock = ManualClock()
        limiter = make_limiter(clock)
        first = limiter.peek("key")
        second = limiter.peek("key")
        self.assertTrue(first.allowed)
        self.assertTrue(second.allowed)
        self.assertEqual(first.remaining, 2)
        self.assertEqual(second.remaining, 2)
        self.assertEqual(limiter.consume("key").remaining, 1)

    def test_sliding_state_survives_store_round_trip_shape(self):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        limiter = make_limiter(clock, store=store)
        limiter.consume("key")
        state = store.get("ratecage:key")
        self.assertEqual(state["v"], 1)
        self.assertEqual(state["c"], 1.0)
        self.assertIn("w", state)
        self.assertIn("p", state)


class TestFixedWindow(unittest.TestCase):
    def test_fixed_window_boundary_allows_new_full_window(self):
        clock = ManualClock(900)
        limiter = make_limiter(clock, algorithm="fixed-window")
        self.assertTrue(limiter.consume("key").allowed)
        self.assertTrue(limiter.consume("key").allowed)
        self.assertFalse(limiter.consume("key").allowed)
        clock.set(1000)
        self.assertTrue(limiter.consume("key").allowed)
        self.assertTrue(limiter.consume("key").allowed)
        self.assertFalse(limiter.consume("key").allowed)

    def test_fixed_window_reset_is_aligned(self):
        clock = ManualClock(900)
        limiter = make_limiter(clock, algorithm="fixed-window")
        decision = limiter.consume("key")
        self.assertEqual(decision.reset_at_ms, 1000)
        self.assertEqual(decision.reset_seconds, 1)

    def test_fixed_backward_clock_does_not_reset(self):
        clock = ManualClock(900)
        limiter = make_limiter(clock, algorithm="fixed-window")
        limiter.consume("key")
        limiter.consume("key")
        clock.set(100)
        self.assertFalse(limiter.consume("key").allowed)

    def test_fixed_cost_exceeds_limit(self):
        clock = ManualClock()
        limiter = make_limiter(clock, algorithm="fixed-window")
        decision = limiter.consume("key", cost=3)
        self.assertEqual(decision.reason, "cost-exceeds-limit")
        self.assertEqual(decision.retry_after_seconds, 1)


class TestTokenBucket(unittest.TestCase):
    def test_token_bucket_capacity_and_refill(self):
        clock = ManualClock()
        limiter = create_rate_limiter(
            algorithm="token-bucket",
            capacity=2,
            refill_per_second=1,
            now=clock,
        )
        self.assertTrue(limiter.consume("key").allowed)
        self.assertTrue(limiter.consume("key").allowed)
        denied = limiter.consume("key")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.retry_after_seconds, 1)
        clock.set(1000)
        self.assertTrue(limiter.consume("key").allowed)
        self.assertFalse(limiter.consume("key").allowed)

    def test_fractional_refill_waits_correctly(self):
        clock = ManualClock()
        limiter = create_rate_limiter(
            algorithm="token-bucket",
            capacity=1,
            refill_per_second=1000.0 / 3.0,
            now=clock,
        )
        self.assertTrue(limiter.consume("key").allowed)
        clock.set(2)
        self.assertFalse(limiter.consume("key").allowed)
        clock.set(3)
        self.assertTrue(limiter.consume("key").allowed)

    def test_two_thousand_fractional_cycles_stay_exact(self):
        clock = ManualClock()
        limiter = create_rate_limiter(
            algorithm="token-bucket",
            capacity=1,
            refill_per_second=1000.0 / 3.0,
            now=clock,
        )
        for cycle in range(2000):
            decision = limiter.consume("key")
            self.assertTrue(decision.allowed, "cycle " + str(cycle))
            clock.advance(3)
        self.assertTrue(limiter.consume("key").allowed)

    def test_backward_clock_does_not_move_update_time_backward(self):
        clock = ManualClock(5000)
        store = MemoryRateStore(now=clock)
        limiter = create_rate_limiter(algorithm="token-bucket", capacity=1, refill_per_second=1, now=clock, store=store)
        limiter.consume("key")
        state_before = store.get("ratecage:key")
        clock.set(1000)
        denied = limiter.consume("key")
        state_after = store.get("ratecage:key")
        self.assertFalse(denied.allowed)
        self.assertEqual(state_after["u"], state_before["u"])

    def test_cost_exceeds_capacity(self):
        clock = ManualClock()
        limiter = create_rate_limiter(algorithm="token-bucket", capacity=2, refill_per_second=1, now=clock)
        decision = limiter.consume("key", cost=3)
        self.assertEqual(decision.reason, "cost-exceeds-limit")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.retry_after_seconds, 1)

    def test_bucket_remaining_is_floored(self):
        clock = ManualClock()
        limiter = create_rate_limiter(algorithm="token-bucket", capacity=2, refill_per_second=1.5, now=clock)
        decision = limiter.consume("key", cost=1)
        self.assertEqual(decision.remaining, 1)


class TestUnicodeKeyValidation(unittest.TestCase):
    def test_surrogate_key_is_rejected_without_unicode_crash(self):
        limiter = create_rate_limiter(now=ManualClock())
        with self.assertRaises(RateCageError) as caught:
            limiter.consume("key\udc80")
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_KEY")
        with self.assertRaises(RateCageError):
            limiter.peek("key\udc80")


class TestKeysAndHeaders(unittest.TestCase):
    def test_direct_key_is_namespaced(self):
        self.assertEqual(create_rate_limit_key("ratecage", "abc"), "ratecage:abc")

    def test_oversized_key_is_hashed(self):
        key = "x" * 300
        storage = create_rate_limit_key("ratecage", key)
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        self.assertEqual(storage, "ratecage:sha256:" + digest)

    def test_reserved_sha256_prefix_is_always_rehashed(self):
        literal = "sha256:" + "a" * 64
        storage = create_rate_limit_key("ratecage", literal)
        digest = hashlib.sha256(literal.encode("utf-8")).hexdigest()
        self.assertEqual(storage, "ratecage:sha256:" + digest)
        self.assertNotEqual(storage, "ratecage:" + literal)

    def test_attacker_literal_cannot_collide_with_oversized_key(self):
        victim = "x" * 300
        victim_key = create_rate_limit_key("ratecage", victim)
        attacker_literal = victim_key.split(":", 1)[1]
        attacker_key = create_rate_limit_key("ratecage", attacker_literal)
        self.assertNotEqual(attacker_key, victim_key)

    def test_unicode_key_hash_is_utf8_stable(self):
        key = "user-é-雪" * 20
        expected = hashlib.sha256(key.encode("utf-8")).hexdigest()
        self.assertTrue(create_rate_limit_key("ratecage", key, 104).endswith(expected))

    def test_max_key_length_too_small_for_hash_rejected(self):
        with self.assertRaises(RateCageError):
            create_rate_limit_key("a" * 32, "x" * 100, 103)

    def test_decision_is_frozen(self):
        decision = create_rate_limiter(now=ManualClock()).consume("key")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            decision.allowed = False

    def test_headers_are_immutable(self):
        decision = create_rate_limiter(now=ManualClock()).consume("key")
        with self.assertRaises(TypeError):
            decision.headers["RateLimit"] = "forged"

    def test_standard_and_legacy_headers(self):
        clock = ManualClock()
        decision = create_rate_limiter(limit=7, window_ms=60000, now=clock).consume("key")
        self.assertEqual(decision.headers["RateLimit-Policy"], "7;w=60")
        self.assertEqual(decision.headers["RateLimit"], "limit=7, remaining=6, reset=60")
        self.assertEqual(decision.headers["X-RateLimit-Limit"], "7")
        self.assertEqual(decision.headers["X-RateLimit-Remaining"], "6")
        self.assertNotIn("Retry-After", decision.headers)

    def test_legacy_headers_can_be_disabled(self):
        decision = create_rate_limiter(limit=7, window_ms=60000, now=ManualClock(), legacy_headers=False).consume("key")
        self.assertIn("RateLimit", decision.headers)
        self.assertNotIn("X-RateLimit-Limit", decision.headers)

    def test_all_headers_can_be_disabled(self):
        limiter = create_rate_limiter(limit=1, window_ms=60000, now=ManualClock(), include_headers=False)
        limiter.consume("key")
        denied = limiter.consume("key")
        self.assertEqual(dict(denied.headers), {})

    def test_header_policy_window_minimum_one_second(self):
        decision = create_rate_limiter(limit=7, window_ms=1, now=ManualClock()).consume("key")
        self.assertEqual(decision.headers["RateLimit-Policy"], "7;w=1")


class TestStoreFailureAndCustomStore(unittest.TestCase):
    def test_store_error_fails_closed_by_default(self):
        limiter = create_rate_limiter(store=BrokenStore(), now=ManualClock())
        decision = limiter.consume("key")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reason, "store-error")
        self.assertEqual(decision.code, "STORE_ERROR")
        self.assertGreaterEqual(decision.retry_after_seconds, 1)
        self.assertIn("Retry-After", decision.headers)

    def test_store_error_fail_open_is_explicit(self):
        limiter = create_rate_limiter(store=BrokenStore(), now=ManualClock(), on_store_error="allow", limit=10)
        decision = limiter.consume("key", cost=2)
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason, "store-error")
        self.assertEqual(decision.remaining, 8)

    def test_fallback_store_without_update_is_serialized(self):
        clock = ManualClock()
        store = DictStore()
        limiter = create_rate_limiter(limit=1000, window_ms=1000, now=clock, store=store)
        threads = []

        def worker():
            for _ in range(50):
                limiter.consume("key")

        for _ in range(8):
            thread = threading.Thread(target=worker)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()
        self.assertEqual(store.data["ratecage:key"]["c"], 400.0)

    def test_corrupt_store_return_shape_fails_closed(self):
        class WeirdStore:
            def get(self, key):
                return 1

            def set(self, key, value, ttl_ms):
                return value

        decision = create_rate_limiter(store=WeirdStore(), now=ManualClock()).consume("key")
        self.assertEqual(decision.reason, "store-error")


class TestAsyncLimiter(unittest.TestCase):
    def test_async_consume_and_peek(self):
        async def run():
            clock = ManualClock()
            limiter = make_limiter(clock)
            first = await limiter.aconsume("key")
            second = await limiter.aconsume("key")
            denied = await limiter.aconsume("key")
            peek = await limiter.apeek("other")
            self.assertTrue(first.allowed)
            self.assertTrue(second.allowed)
            self.assertFalse(denied.allowed)
            self.assertTrue(peek.allowed)

        asyncio.run(run())

    def test_async_store_error_fails_closed(self):
        async def run():
            limiter = create_rate_limiter(store=BrokenStore(), now=ManualClock())
            decision = await limiter.aconsume("key")
            self.assertEqual(decision.reason, "store-error")
            self.assertFalse(decision.allowed)

        asyncio.run(run())

    def test_async_fallback_store_is_atomic_across_event_loops(self):
        store = DictStore()
        limiter = create_rate_limiter(limit=10000, window_ms=1000, now=ManualClock(), store=store)
        errors = []
        old_interval = sys.getswitchinterval()

        def worker():
            async def run():
                for _ in range(100):
                    await limiter.aconsume("key")

            try:
                asyncio.run(run())
            except BaseException as exc:
                errors.append(exc)

        sys.setswitchinterval(0.000001)
        try:
            threads = [threading.Thread(target=worker) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            sys.setswitchinterval(old_interval)
        self.assertEqual(errors, [])
        self.assertEqual(store.data["ratecage:key"]["c"], 200.0)


if __name__ == "__main__":
    unittest.main()
