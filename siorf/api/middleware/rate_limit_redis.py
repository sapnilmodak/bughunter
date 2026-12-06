"""
Redis-based rate limiting middleware.

Provides distributed rate limiting using Redis with fallback to in-memory.
"""

import time
import os
import uuid
from typing import Dict, Tuple, Optional
from collections import defaultdict

# Try to import Redis
try:
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    aioredis = None

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class RedisRateLimiter:
    """
    Redis-based rate limiter with sliding window algorithm.
    
    Falls back to in-memory storage if Redis is unavailable.
    """
    
    def __init__(self, per_user_limit: int = 100, per_ip_limit: int = 200):
        """
        Initialize Redis rate limiter.
        
        Args:
            per_user_limit: Requests per minute per user
            per_ip_limit: Requests per minute per IP
        """
        self.per_user_limit = per_user_limit
        self.per_ip_limit = per_ip_limit
        self.logger = Logger.get_logger(__name__)
        
        # Redis client
        self.redis_client: Optional[aioredis.Redis] = None
        self.use_redis = False
        # After a Redis error: do not try again before this time (backoff doubles).
        self.redis_retry_at = 0.0
        self.redis_backoff = 0.0
        self.max_redis_backoff = 60.0

        # Fallback in-memory storage
        self.user_requests: Dict[str, list] = defaultdict(list)
        self.ip_requests: Dict[str, list] = defaultdict(list)
        self.last_cleanup = time.time()
        self.cleanup_interval = 60
        
        # Initialize Redis if available
        if REDIS_AVAILABLE:
            self._init_redis()
    
    def _init_redis(self) -> None:
        """Initialize Redis connection."""
        redis_url = os.getenv("REDIS_URL")
        redis_password = os.getenv("REDIS_PASSWORD")
        
        if redis_url:
            try:
                # aioredis.from_url supports password in URL or as parameter
                # If password is provided, use it as parameter (cleaner)
                connection_params = {
                    "decode_responses": True,
                    # A hung Redis must not stall every request.
                    "socket_connect_timeout": 1,
                    "socket_timeout": 1,
                }
                
                if redis_password:
                    connection_params["password"] = redis_password
                
                self.redis_client = aioredis.from_url(redis_url, **connection_params)
                self.use_redis = True
                self.logger.info("Using Redis for rate limiting")
            except Exception as e:
                self.logger.warning(f"Failed to connect to Redis, using in-memory rate limiting: {e}")
                self.use_redis = False
        else:
            self.logger.debug("REDIS_URL not set, using in-memory rate limiting")
    
    async def _check_rate_limit_redis(
        self,
        identifier: str,
        limit: int,
        key_prefix: str
    ) -> Tuple[bool, int]:
        """
        Check rate limit using Redis (sliding window).
        
        Args:
            identifier: User ID or IP address
            limit: Maximum requests per minute
            key_prefix: Redis key prefix ("user:" or "ip:")
            
        Returns:
            (is_allowed, remaining_requests) tuple
        """
        if not self.redis_client:
            return False, 0
        
        try:
            key = f"{key_prefix}:{identifier}"
            now = time.time()
            minute_ago = now - 60
            
            # Use sorted set for sliding window. The member must be unique
            # per request — using str(now) as the member let concurrent or
            # same-tick requests (time.time() has limited resolution, and
            # multiple requests can land in the same tick under load)
            # overwrite each other's sorted-set entry instead of adding a
            # new one, undercounting real request volume and letting more
            # than `limit` through. A uuid suffix keeps every request its
            # own member while `now` remains the score used for windowing.
            await self.redis_client.zadd(key, {f"{now}:{uuid.uuid4().hex}": now})
            
            # Remove old entries (older than 1 minute)
            await self.redis_client.zremrangebyscore(key, 0, minute_ago)
            
            # Count requests in last minute
            count = await self.redis_client.zcard(key)
            
            # Set expiration (cleanup after 2 minutes of inactivity)
            await self.redis_client.expire(key, 120)
            
            # count includes the request just added by zadd above (added
            # before this zcard runs), so `count` counts this request too.
            # Allowing while count <= limit means: allow this request if
            # doing so keeps the window at or under `limit` total — i.e.
            # exactly `limit` requests get through per window, same bound
            # the in-memory path enforces by counting *before* adding and
            # checking `< limit` there instead. Both are the same policy;
            # they just count at a different point relative to the add.
            is_allowed = count <= limit
            remaining = max(0, limit - count)

            self.redis_backoff = 0.0
            return is_allowed, remaining

        except Exception as e:
            self.redis_backoff = min(self.max_redis_backoff, max(1.0, self.redis_backoff * 2))
            self.redis_retry_at = time.monotonic() + self.redis_backoff
            self.logger.warning(
                f"Redis rate limit check failed, using in-memory for {self.redis_backoff:.0f}s: {e}"
            )
            return self._check_rate_limit_memory(identifier, limit, self._memory_bucket(key_prefix))

    def _memory_bucket(self, key_prefix: str) -> Dict[str, list]:
        return self.user_requests if key_prefix == "user" else self.ip_requests
    
    def _check_rate_limit_memory(
        self,
        identifier: str,
        limit: int,
        requests_dict: Dict[str, list]
    ) -> Tuple[bool, int]:
        """
        Check rate limit using in-memory storage.
        
        Args:
            identifier: User ID or IP address
            limit: Maximum requests per minute
            requests_dict: Dictionary storing request timestamps
            
        Returns:
            (is_allowed, remaining_requests) tuple
        """
        now = time.time()
        minute_ago = now - 60
        
        # Get requests in the last minute
        recent_requests = [
            ts for ts, _ in requests_dict[identifier]
            if ts > minute_ago
        ]
        
        count = len(recent_requests)
        is_allowed = count < limit
        
        if is_allowed:
            # Add current request
            requests_dict[identifier].append((now, 1))
        
        remaining = max(0, limit - count)
        
        return is_allowed, remaining
    
    async def check_rate_limit(
        self,
        identifier: str,
        limit: int,
        key_prefix: str = "rate_limit"
    ) -> Tuple[bool, int]:
        """
        Check rate limit (Redis or in-memory).
        
        Args:
            identifier: User ID or IP address
            limit: Maximum requests per minute
            key_prefix: Key prefix for Redis
            
        Returns:
            (is_allowed, remaining_requests) tuple
        """
        if self.use_redis and self.redis_client and time.monotonic() >= self.redis_retry_at:
            return await self._check_rate_limit_redis(identifier, limit, key_prefix)
        return self._check_rate_limit_memory(identifier, limit, self._memory_bucket(key_prefix))
    
    def _cleanup_old_entries(self):
        """Remove rate limit entries older than 1 minute (in-memory only)."""
        now = time.time()
        if now - self.last_cleanup < self.cleanup_interval:
            return
        
        cutoff = now - 60
        
        # Cleanup user requests
        for user_id in list(self.user_requests.keys()):
            self.user_requests[user_id] = [
                (ts, count) for ts, count in self.user_requests[user_id]
                if ts > cutoff
            ]
            if not self.user_requests[user_id]:
                del self.user_requests[user_id]
        
        # Cleanup IP requests
        for ip in list(self.ip_requests.keys()):
            self.ip_requests[ip] = [
                (ts, count) for ts, count in self.ip_requests[ip]
                if ts > cutoff
            ]
            if not self.ip_requests[ip]:
                del self.ip_requests[ip]
        
        self.last_cleanup = now
    
    async def close(self) -> None:
        """Close Redis connection."""
        if self.redis_client:
            try:
                await self.redis_client.close()
            except Exception as e:
                self.logger.warning(f"Error closing Redis connection: {e}")

