"""Memory-bounded LRU store, expiry, thread-safety, and async store tests."""

from __future__ import annotations

import asyncio
import sys
import threading
import unittest

from pyratecage import AsyncMemoryRateStore, MemoryRateStore, RateCageError
from pyratecage.store import _CrossLoopAsyncLock

from _support import ManualClock, add_matrix_tests

INVALID_KEYS = [
    "",
    None,
    0,
    1,
    True,
    False,
    [],
    {},
    object(),
    "key\x00",
    "key\x01",
    "key\x07",
    "key\x08",
    "key\x09",
    "key\x0a",
    "key\x0d",
    "key\x1f",
    "key\x7f",
]

INVALID_TTLS = [
    0,
    -1,
    -0.1,
    None,
    True,
    False,
    "1000",
    [],
    {},
    float("nan"),
    float("inf"),
    float("-inf"),
    2592000001,
    2592000000.1,
]

INVALID_STORE_OPTIONS = [
    {"max_keys": 0},
    {"max_keys": -1},
    {"max_keys": 1.0},
    {"max_keys": True},
    {"max_keys": 1000001},
    {"max_key_length": 31},
    {"max_key_length": 4097},
    {"max_key_length": 256.0},
    {"prune_scan_limit": 0},
    {"prune_scan_limit": 257},
    {"prune_scan_limit": 1.0},
    {"now": 1},
    {"now": "clock"},
]

LRU_CAPACITIES = list(range(1, 31))
TTL_BOUNDARIES = [0.1, 0.4, 0.9, 1, 1.1, 10, 999.9, 1000, 1000.1]


class TestInvalidKeys(unittest.TestCase):
    def check_key(self, case):
        store = MemoryRateStore()
        with self.assertRaises(RateCageError) as caught:
            store.set(case, {"v": 1}, 1000)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_KEY")
        with self.assertRaises(RateCageError):
            store.get(case)
        with self.assertRaises(RateCageError):
            store.delete(case)


add_matrix_tests(TestInvalidKeys, "invalid_key", INVALID_KEYS, TestInvalidKeys.check_key)


class TestInvalidTtls(unittest.TestCase):
    def check_ttl(self, case):
        store = MemoryRateStore()
        with self.assertRaises(RateCageError):
            store.set("key", {"v": 1}, case)
        with self.assertRaises(RateCageError):
            store.update("key", lambda current, now: {"v": 1}, case)


add_matrix_tests(TestInvalidTtls, "invalid_ttl", INVALID_TTLS, TestInvalidTtls.check_ttl)


class TestInvalidStoreOptions(unittest.TestCase):
    def check_options(self, case):
        with self.assertRaises(RateCageError):
            MemoryRateStore(**case)


add_matrix_tests(TestInvalidStoreOptions, "invalid_store_option", INVALID_STORE_OPTIONS, TestInvalidStoreOptions.check_options)


class TestLruCapacityMatrix(unittest.TestCase):
    def check_capacity(self, capacity):
        clock = ManualClock()
        store = MemoryRateStore(max_keys=capacity, now=clock)
        for index in range(capacity + 2):
            store.set("key-" + str(index), {"v": index}, 1000)
        self.assertEqual(store.size, capacity)
        self.assertIsNone(store.get("key-0"))
        self.assertIsNone(store.get("key-1"))
        self.assertIsNotNone(store.get("key-" + str(capacity + 1)))
        self.assertLessEqual(len(store.snapshot_keys()), capacity)


add_matrix_tests(TestLruCapacityMatrix, "lru_capacity", LRU_CAPACITIES, TestLruCapacityMatrix.check_capacity)


class TestTtlBoundaryMatrix(unittest.TestCase):
    def check_ttl(self, ttl):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        store.set("key", {"v": 1}, ttl)
        clock.set(0 if ttl >= 1 else -0.01)
        self.assertIsNotNone(store.get("key"))
        clock.set(float(int(ttl + 0.999999)))
        if clock.value >= ttl:
            self.assertIsNone(store.get("key"))


add_matrix_tests(TestTtlBoundaryMatrix, "ttl_boundary", TTL_BOUNDARIES, TestTtlBoundaryMatrix.check_ttl)


class TestStoreSpecificBehavior(unittest.TestCase):
    def test_lru_hit_refreshes_eviction_order(self):
        clock = ManualClock()
        store = MemoryRateStore(max_keys=2, now=clock)
        store.set("a", {"v": 1}, 1000)
        store.set("b", {"v": 2}, 1000)
        self.assertEqual(store.get("a"), {"v": 1})
        store.set("c", {"v": 3}, 1000)
        self.assertIsNotNone(store.get("a"))
        self.assertIsNone(store.get("b"))
        self.assertIsNotNone(store.get("c"))

    def test_expired_entries_are_pruned_before_insert(self):
        clock = ManualClock()
        store = MemoryRateStore(max_keys=2, now=clock)
        store.set("old", {"v": 1}, 10)
        clock.set(11)
        store.set("new", {"v": 2}, 1000)
        self.assertIsNone(store.get("old"))
        self.assertEqual(store.size, 1)

    def test_prune_scan_limit_bounds_work(self):
        clock = ManualClock()
        store = MemoryRateStore(max_keys=100, prune_scan_limit=1, now=clock)
        for index in range(40):
            store.set("key-" + str(index), {"v": index}, 10)
        clock.set(11)
        removed = store.prune_expired_opportunistic()
        self.assertLessEqual(removed, 1)
        self.assertEqual(store.prune_expired(), 39)

    def test_full_prune_removes_all_expired(self):
        clock = ManualClock()
        store = MemoryRateStore(now=clock)
        store.set("a", {"v": 1}, 10)
        store.set("b", {"v": 2}, 10)
        store.set("c", {"v": 3}, 10000)
        clock.set(11)
        self.assertEqual(store.prune_expired(), 2)
        self.assertIsNotNone(store.get("c"))

    def test_values_are_copied_on_write_and_read(self):
        store = MemoryRateStore()
        value = {"nested": 1, "items": [1, 2]}
        store.set("key", value, 1000)
        value["nested"] = 99
        first = store.get("key")
        self.assertEqual(first["nested"], 1)
        first["nested"] = 88
        self.assertEqual(store.get("key")["nested"], 1)

    def test_backward_store_clock_is_clamped(self):
        clock = ManualClock(1000)
        store = MemoryRateStore(now=clock)
        first = store.now_ms()
        clock.set(1)
        second = store.now_ms()
        self.assertEqual(first, 1000.0)
        self.assertEqual(second, 1000.0)
        clock.set(1001)
        self.assertEqual(store.now_ms(), 1001.0)

    def test_invalid_store_clock_raises(self):
        store = MemoryRateStore(now=lambda: float("nan"))
        with self.assertRaises(RateCageError):
            store.now_ms()

    def test_update_receives_none_and_time(self):
        store = MemoryRateStore()
        seen = []

        def updater(current, now):
            seen.append((current, isinstance(now, float)))
            return {"count": 1}

        result = store.update("key", updater, 1000)
        self.assertEqual(result, {"count": 1})
        self.assertEqual(seen, [(None, True)])

    def test_update_none_deletes_key(self):
        store = MemoryRateStore()
        store.set("key", {"v": 1}, 1000)
        result = store.update("key", lambda current, now: None, 1000)
        self.assertIsNone(result)
        self.assertIsNone(store.get("key"))

    def test_update_exception_does_not_corrupt_existing_state(self):
        store = MemoryRateStore()
        store.set("key", {"v": 1}, 1000)

        def broken(current, now):
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            store.update("key", broken, 1000)
        self.assertEqual(store.get("key"), {"v": 1})

    def test_delete_and_clear(self):
        store = MemoryRateStore()
        store.set("a", {"v": 1}, 1000)
        store.set("b", {"v": 2}, 1000)
        self.assertTrue(store.delete("a"))
        self.assertFalse(store.delete("a"))
        self.assertIsNotNone(store.get("b"))
        store.clear()
        self.assertEqual(store.size, 0)

    def test_max_key_length_enforced_by_bytes(self):
        store = MemoryRateStore(max_key_length=32)
        with self.assertRaises(RateCageError) as caught:
            store.set("é" * 17, {"v": 1}, 1000)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_KEY")

    def test_threaded_updates_are_atomic(self):
        store = MemoryRateStore(max_keys=10)
        threads = []

        def worker():
            for _ in range(100):
                def updater(current, now):
                    state = dict(current or {"count": 0})
                    state["count"] += 1
                    return state

                store.update("key", updater, 1000)

        for _ in range(8):
            thread = threading.Thread(target=worker)
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()
        self.assertEqual(store.get("key")["count"], 800)

    def test_threaded_insertions_never_exceed_cap(self):
        store = MemoryRateStore(max_keys=100)
        threads = []

        def worker(offset):
            for index in range(250):
                store.set("key-" + str(offset + index), {"v": index}, 10000)

        for lane in range(8):
            thread = threading.Thread(target=worker, args=(lane * 1000,))
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()
        self.assertEqual(store.size, 100)
        self.assertLessEqual(len(store.snapshot_keys()), 100)

    def test_sync_store_rejects_awaitable_updater_result(self):
        store = MemoryRateStore()

        async def async_update():
            return {"v": 1}

        pending = async_update()
        try:
            with self.assertRaises(RateCageError):
                store.update("key", lambda current, now: pending, 1000)
        finally:
            pending.close()

    def test_surrogate_key_is_rejected_without_unicode_crash(self):
        store = MemoryRateStore()
        key = "key\udc80"
        with self.assertRaises(RateCageError) as caught:
            store.set(key, {"v": 1}, 1000)
        self.assertEqual(caught.exception.code, "ERR_RATECAGE_INVALID_KEY")
        with self.assertRaises(RateCageError):
            store.get(key)
        with self.assertRaises(RateCageError):
            store.delete(key)
        with self.assertRaises(RateCageError):
            store.update(key, lambda current, now: {"v": 1}, 1000)


class TestAsyncMemoryStore(unittest.TestCase):
    def test_async_store_basic_lifecycle(self):
        async def run():
            clock = ManualClock()
            store = AsyncMemoryRateStore(now=clock)
            await store.set("key", {"v": 1}, 1000)
            self.assertEqual(await store.get("key"), {"v": 1})
            result = await store.update("key", lambda current, now: {"v": current["v"] + 1}, 1000)
            self.assertEqual(result, {"v": 2})
            self.assertTrue(await store.delete("key"))
            self.assertIsNone(await store.get("key"))
            await store.set("x", {"v": 3}, 1)
            clock.set(2)
            self.assertEqual(await store.prune_expired(), 1)

        asyncio.run(run())

    def test_async_update_may_be_awaitable(self):
        async def run():
            store = AsyncMemoryRateStore()

            async def updater(current, now):
                await asyncio.sleep(0)
                return {"count": (current or {"count": 0})["count"] + 1}

            await store.update("key", updater, 1000)
            self.assertEqual((await store.get("key"))["count"], 1)

        asyncio.run(run())

    def test_async_concurrent_updates_are_atomic(self):
        async def run():
            store = AsyncMemoryRateStore()

            async def worker():
                for _ in range(50):
                    await store.update(
                        "key",
                        lambda current, now: {"count": (current or {"count": 0})["count"] + 1},
                        1000,
                    )

            await asyncio.gather(*(worker() for _ in range(8)))
            self.assertEqual((await store.get("key"))["count"], 400)

        asyncio.run(run())

    def test_async_store_lru_bound(self):
        async def run():
            store = AsyncMemoryRateStore(max_keys=10)
            for index in range(20):
                await store.set("key-" + str(index), {"v": index}, 1000)
            self.assertEqual(store.size, 10)
            self.assertIsNone(await store.get("key-0"))
            self.assertIsNotNone(await store.get("key-19"))
            await store.clear()
            self.assertEqual(store.size, 0)

        asyncio.run(run())

    def test_cross_loop_synchronous_updates_are_atomic(self):
        store = AsyncMemoryRateStore()
        errors = []
        old_interval = sys.getswitchinterval()

        def updater(current, now):
            return {"count": (current or {"count": 0})["count"] + 1}

        def worker():
            async def run():
                for _ in range(150):
                    await store.update("key", updater, 10000)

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

        async def read_count():
            return (await store.get("key"))["count"]

        self.assertEqual(asyncio.run(read_count()), 300)

    def test_cancelled_lock_waiter_does_not_block_mutex(self):
        async def run():
            lock = _CrossLoopAsyncLock()
            await lock.acquire()
            waiter = asyncio.create_task(lock.acquire())
            await asyncio.sleep(0)
            waiter.cancel()
            try:
                await waiter
            except asyncio.CancelledError:
                pass
            lock.release()
            await asyncio.wait_for(lock.acquire(), 1)
            lock.release()

        asyncio.run(run())

    def test_cross_loop_awaitable_updates_are_atomic(self):
        store = AsyncMemoryRateStore()
        errors = []

        async def updater(current, now):
            await asyncio.sleep(0)
            return {"count": (current or {"count": 0})["count"] + 1}

        def worker():
            async def run():
                for _ in range(50):
                    await store.update("key", updater, 10000)

            try:
                asyncio.run(run())
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])

        async def read_count():
            return (await store.get("key"))["count"]

        self.assertEqual(asyncio.run(read_count()), 100)


if __name__ == "__main__":
    unittest.main()
