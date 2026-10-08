"""Tests for src.utils.concurrency."""

from __future__ import annotations

import asyncio

import pytest

from src.utils.concurrency import bounded_gather, run_with_timeout


class TestBoundedGather:
    @pytest.mark.asyncio
    async def test_preserves_order(self) -> None:
        async def worker(x: int) -> int:
            await asyncio.sleep(0.01 * (5 - x))  # later items finish first
            return x * 2

        results = await bounded_gather([1, 2, 3, 4], worker, max_concurrency=4)
        assert results == [2, 4, 6, 8]

    @pytest.mark.asyncio
    async def test_respects_concurrency_limit(self) -> None:
        active = 0
        max_active = 0

        async def worker(_: int) -> None:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            await asyncio.sleep(0.02)
            active -= 1

        await bounded_gather(list(range(10)), worker, max_concurrency=3)
        assert max_active <= 3

    @pytest.mark.asyncio
    async def test_on_error_provides_fallback(self) -> None:
        async def worker(x: int) -> int:
            if x == 2:
                raise ValueError("boom")
            return x

        results = await bounded_gather(
            [1, 2, 3], worker, max_concurrency=2, on_error=lambda item, exc: -1
        )
        assert results == [1, -1, 3]

    @pytest.mark.asyncio
    async def test_without_on_error_propagates(self) -> None:
        async def worker(x: int) -> int:
            if x == 2:
                raise ValueError("boom")
            return x

        with pytest.raises(ValueError, match="boom"):
            await bounded_gather([1, 2, 3], worker, max_concurrency=2)

    @pytest.mark.asyncio
    async def test_rejects_invalid_concurrency(self) -> None:
        async def worker(x: int) -> int:
            return x

        with pytest.raises(ValueError, match="max_concurrency"):
            await bounded_gather([1], worker, max_concurrency=0)

    @pytest.mark.asyncio
    async def test_empty_items_returns_empty(self) -> None:
        async def worker(x: int) -> int:
            return x

        assert await bounded_gather([], worker, max_concurrency=2) == []


class TestRunWithTimeout:
    @pytest.mark.asyncio
    async def test_fast_operation_completes(self) -> None:
        async def fast() -> str:
            return "done"

        result = await run_with_timeout(fast(), timeout_seconds=1.0)
        assert result == "done"

    @pytest.mark.asyncio
    async def test_slow_operation_times_out(self) -> None:
        async def slow() -> None:
            await asyncio.sleep(5)

        with pytest.raises(TimeoutError, match="too slow"):
            await run_with_timeout(slow(), timeout_seconds=0.05, timeout_message="too slow")
