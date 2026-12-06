from unittest.mock import AsyncMock

import pytest

from siorf.api.middleware.rate_limit_redis import RedisRateLimiter


class _FakeRedis:
    """Minimal fake of the redis.asyncio sorted-set calls this limiter uses."""

    def __init__(self):
        self.members = {}

    async def zadd(self, key, mapping):
        self.members.setdefault(key, {}).update(mapping)

    async def zremrangebyscore(self, key, min_score, max_score):
        bucket = self.members.get(key, {})
        self.members[key] = {m: s for m, s in bucket.items() if not (min_score <= s <= max_score)}

    async def zcard(self, key):
        return len(self.members.get(key, {}))

    async def expire(self, key, seconds):
        return True


@pytest.mark.asyncio
async def test_exactly_limit_requests_are_all_allowed():
    limiter = RedisRateLimiter()
    limiter.redis_client = _FakeRedis()
    limiter.use_redis = True

    results = []
    for _ in range(5):
        allowed, _ = await limiter._check_rate_limit_redis("user-1", limit=5, key_prefix="user")
        results.append(allowed)

    assert results == [True, True, True, True, True]


@pytest.mark.asyncio
async def test_request_beyond_limit_is_rejected():
    """Exactly `limit` requests are allowed per window; the (limit + 1)-th
    must be blocked."""
    limiter = RedisRateLimiter()
    limiter.redis_client = _FakeRedis()
    limiter.use_redis = True

    for _ in range(5):
        await limiter._check_rate_limit_redis("user-1", limit=5, key_prefix="user")

    sixth_allowed, remaining = await limiter._check_rate_limit_redis("user-1", limit=5, key_prefix="user")

    assert sixth_allowed is False
    assert remaining == 0


@pytest.mark.asyncio
async def test_matches_in_memory_semantics_at_the_boundary():
    """Both backends should agree on exactly how many requests are allowed
    per window for the same limit."""
    redis_limiter = RedisRateLimiter()
    redis_limiter.redis_client = _FakeRedis()
    redis_limiter.use_redis = True

    memory_limiter = RedisRateLimiter()
    memory_limiter.use_redis = False

    redis_results = []
    memory_results = []
    for _ in range(7):
        allowed, _ = await redis_limiter._check_rate_limit_redis("u", limit=5, key_prefix="user")
        redis_results.append(allowed)
        allowed, _ = memory_limiter._check_rate_limit_memory("u", 5, memory_limiter.user_requests)
        memory_results.append(allowed)

    assert redis_results == memory_results
    assert redis_results == [True, True, True, True, True, False, False]
