"""
Cache - Caching layer

Provides response caching, baseline caching, result caching,
and intelligent eviction. Supports Redis for distributed caching.
"""

import time
import json
import os
from collections import OrderedDict
from typing import Optional, Dict, Any, Tuple
from siorf.utils.logger import Logger

# Try to import Redis
try:
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    aioredis = None


class Cache:
    """
    Cache for SIORF.
    
    Intelligent caching with smart eviction.
    Supports Redis for distributed caching, falls back to in-memory.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """Initialize cache."""
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.max_items = self._get_max_items()
        self.default_ttl = self.config.get("default_ttl", None)
        
        # Try to use Redis if available
        self.redis_client: Optional[Any] = None
        self.use_redis = False
        
        if REDIS_AVAILABLE:
            redis_url = os.getenv("REDIS_URL")
            redis_password = os.getenv("REDIS_PASSWORD")
            if redis_url:
                try:
                    # aioredis.from_url supports password as parameter
                    connection_params = {
                        "decode_responses": True
                    }
                    
                    if redis_password:
                        connection_params["password"] = redis_password
                    
                    self.redis_client = aioredis.from_url(redis_url, **connection_params)
                    self.use_redis = True
                    self.logger.info("Using Redis for caching")
                except Exception as e:
                    self.logger.warning(f"Failed to connect to Redis, using in-memory cache: {e}")
                    self.use_redis = False
        
        # In-memory fallback
        if not self.use_redis:
            self._store: "OrderedDict[str, Tuple[Any, Optional[float]]]" = OrderedDict()
    
    async def get(self, key: str) -> Optional[Any]:
        """
        Get from cache.
        
        Args:
            key: Cache key
            
        Returns:
            Cached value or None
        """
        if self.use_redis and self.redis_client:
            try:
                cached = await self.redis_client.get(key)
                if cached:
                    return json.loads(cached)
                return None
            except Exception as e:
                self.logger.warning(f"Redis get failed, falling back to in-memory: {e}")
                self.use_redis = False
        
        # In-memory cache
        self._cleanup_expired()
        if key not in self._store:
            return None
        value, expires_at = self._store.pop(key)
        if expires_at is not None and expires_at <= time.time():
            return None
        # Refresh LRU
        self._store[key] = (value, expires_at)
        return value
    
    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> None:
        """
        Set in cache.
        
        Args:
            key: Cache key
            value: Value to cache
            ttl: Time to live in seconds
        """
        ttl_value = ttl if ttl is not None else self.default_ttl
        
        if self.use_redis and self.redis_client:
            try:
                # Serialize value
                serialized = json.dumps(value)
                if ttl_value:
                    await self.redis_client.setex(key, int(ttl_value), serialized)
                else:
                    await self.redis_client.set(key, serialized)
                return
            except Exception as e:
                self.logger.warning(f"Redis set failed, falling back to in-memory: {e}")
                self.use_redis = False
        
        # In-memory cache
        expires_at = (time.time() + ttl_value) if isinstance(ttl_value, (int, float)) else None
        if key in self._store:
            self._store.pop(key)
        self._store[key] = (value, expires_at)
        self._evict_if_needed()
    
    async def delete(self, key: str) -> None:
        """
        Delete from cache.
        
        Args:
            key: Cache key
        """
        if self.use_redis and self.redis_client:
            try:
                await self.redis_client.delete(key)
                return
            except Exception as e:
                self.logger.warning(f"Redis delete failed: {e}")
        
        # In-memory cache
        self._store.pop(key, None)
    
    async def clear(self) -> None:
        """Clear all cache entries."""
        if self.use_redis and self.redis_client:
            try:
                await self.redis_client.flushdb()
                return
            except Exception as e:
                self.logger.warning(f"Redis clear failed: {e}")
        
        # In-memory cache
        self._store.clear()
    
    async def close(self) -> None:
        """Close cache connections."""
        if self.redis_client:
            try:
                await self.redis_client.close()
            except Exception:
                pass

    def _get_max_items(self) -> int:
        size = self.config.get("cache_size", "adaptive")
        if size == "adaptive":
            return 1024
        if isinstance(size, int):
            return max(1, size)
        return 1024

    def _cleanup_expired(self) -> None:
        now = time.time()
        expired_keys = [k for k, (_, exp) in self._store.items() if exp is not None and exp <= now]
        for key in expired_keys:
            self._store.pop(key, None)

    def _evict_if_needed(self) -> None:
        self._cleanup_expired()
        while len(self._store) > self.max_items:
            self._store.popitem(last=False)

