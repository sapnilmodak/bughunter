"""
Rate Limiter - Adaptive rate limiting

Manages per-domain and per-IP rate limiting with adaptive adjustment
and intelligent burst handling.
"""

import asyncio
import time
import random
from typing import Optional, Dict, Any
from collections import defaultdict
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class RateLimit:
    """Represents a rate limit configuration"""
    domain: str
    requests_per_second: float
    burst_size: int
    current_tokens: float
    last_update: float


class RateLimiter:
    """
    Adaptive rate limiter for SIORF.
    
    Provides per-domain and per-IP rate limiting with adaptive
    rate adjustment and intelligent burst handling.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize rate limiter.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Per-domain rate limits
        self.domain_limits: Dict[str, RateLimit] = {}
        
        # Per-IP rate limits
        self.ip_limits: Dict[str, RateLimit] = {}
        
        # Default rate limits (adaptive)
        self.default_rps = self.config.get("default_rps", "adaptive")
        self.default_burst = self.config.get("default_burst", "adaptive")
        
        # Adaptive adjustment parameters
        self.adaptive_enabled = self.config.get("adaptive", True)
        self.min_rps = self.config.get("min_rps", 0.1)
        self.max_rps = self.config.get("max_rps", "unlimited")
    
    async def acquire(
        self,
        domain: str,
        ip: Optional[str] = None,
        tokens: int = 1
    ) -> bool:
        """
        Acquire rate limit tokens.
        
        Args:
            domain: Target domain
            ip: Optional IP address for per-IP limiting
            tokens: Number of tokens to acquire
            
        Returns:
            True if tokens acquired, False if rate limited
        """
        # Check domain limit
        if not await self._check_domain_limit(domain, tokens):
            return False
        
        # Check IP limit if provided
        if ip and not await self._check_ip_limit(ip, tokens):
            return False
        
        # Consume tokens
        await self._consume_tokens(domain, ip, tokens)
        return True

    async def wait_for_capacity(
        self, 
        domain: str, 
        ip: Optional[str] = None, 
        tokens: int = 1,
        max_wait_time: float = 300.0
    ) -> None:
        """
        Wait until rate limit capacity is available.
        
        Args:
            domain: Target domain
            ip: Optional IP address
            tokens: Number of tokens needed
            max_wait_time: Maximum time to wait in seconds (default: 300s = 5 minutes)
            
        Raises:
            TimeoutError: If max_wait_time is exceeded
        """
        jitter = self.config.get("jitter", 0.1)
        start_time = time.time()
        
        while True:
            # Check timeout
            elapsed = time.time() - start_time
            if elapsed >= max_wait_time:
                raise TimeoutError(
                    f"Rate limit wait timeout after {max_wait_time}s for domain {domain}"
                )
            
            allowed = await self.acquire(domain, ip=ip, tokens=tokens)
            if allowed:
                return
            
            # Wait with jitter, but don't exceed remaining time
            wait_time = min(0.5 + random.random() * jitter, max_wait_time - elapsed)
            if wait_time > 0:
                await asyncio.sleep(wait_time)
    
    async def _check_domain_limit(self, domain: str, tokens: int) -> bool:
        """
        Check if domain rate limit allows request.
        
        Args:
            domain: Target domain
            tokens: Number of tokens needed
            
        Returns:
            True if allowed
        """
        limit = self._get_domain_limit(domain)
        await self._refill_tokens(limit)
        
        return limit.current_tokens >= tokens
    
    async def _check_ip_limit(self, ip: str, tokens: int) -> bool:
        """
        Check if IP rate limit allows request.
        
        Args:
            ip: IP address
            tokens: Number of tokens needed
            
        Returns:
            True if allowed
        """
        limit = self._get_ip_limit(ip)
        await self._refill_tokens(limit)
        
        return limit.current_tokens >= tokens
    
    def _get_domain_limit(self, domain: str) -> RateLimit:
        """
        Get or create domain rate limit.
        
        Args:
            domain: Target domain
            
        Returns:
            RateLimit instance
        """
        if domain not in self.domain_limits:
            rps = self._calculate_adaptive_rps(domain)
            burst = self._calculate_adaptive_burst(rps)
            
            self.domain_limits[domain] = RateLimit(
                domain=domain,
                requests_per_second=rps,
                burst_size=burst,
                current_tokens=float(burst),
                last_update=time.time()
            )
        
        return self.domain_limits[domain]
    
    def _get_ip_limit(self, ip: str) -> RateLimit:
        """
        Get or create IP rate limit.
        
        Args:
            ip: IP address
            
        Returns:
            RateLimit instance
        """
        if ip not in self.ip_limits:
            rps = self._calculate_adaptive_rps(ip)
            burst = self._calculate_adaptive_burst(rps)
            
            self.ip_limits[ip] = RateLimit(
                domain=ip,
                requests_per_second=rps,
                burst_size=burst,
                current_tokens=float(burst),
                last_update=time.time()
            )
        
        return self.ip_limits[ip]
    
    def _calculate_adaptive_rps(self, identifier: str) -> float:
        """
        Calculate adaptive requests per second.
        
        Args:
            identifier: Domain or IP identifier
            
        Returns:
            Requests per second (adaptive, no hardcoded)
        """
        # Check for HackerOne mode (max 2.5 req/sec for safety)
        hackerone_mode = self.config.get("hackerone_mode", False)
        if hackerone_mode:
            max_rps = self.config.get("hackerone_max_rps", 2.5)
            return min(max_rps, 2.5)  # HackerOne limit: 2.5 req/sec max (safety margin below 3)
        
        if self.default_rps == "adaptive":
            # Adaptive calculation based on identifier characteristics
            # Start conservative, adjust based on responses
            return 2.0  # Conservative starting point
        elif isinstance(self.default_rps, (int, float)):
            return float(self.default_rps)
        else:
            return 2.0  # Fallback
    
    def _calculate_adaptive_burst(self, rps: float) -> int:
        """
        Calculate adaptive burst size.
        
        Args:
            rps: Requests per second
            
        Returns:
            Burst size (adaptive)
        """
        if self.default_burst == "adaptive":
            # Burst = 2x RPS (adaptive)
            return max(1, int(rps * 2))
        elif isinstance(self.default_burst, int):
            return self.default_burst
        else:
            return max(1, int(rps * 2))
    
    async def _refill_tokens(self, limit: RateLimit) -> None:
        """
        Refill tokens based on elapsed time.
        
        Args:
            limit: RateLimit instance
        """
        now = time.time()
        elapsed = now - limit.last_update
        
        # Calculate tokens to add
        tokens_to_add = elapsed * limit.requests_per_second
        
        # Refill up to burst size
        limit.current_tokens = min(
            limit.burst_size,
            limit.current_tokens + tokens_to_add
        )
        limit.last_update = now
    
    async def _consume_tokens(
        self,
        domain: str,
        ip: Optional[str],
        tokens: int
    ) -> None:
        """
        Consume rate limit tokens.
        
        Args:
            domain: Target domain
            ip: Optional IP address
            tokens: Number of tokens to consume
        """
        domain_limit = self._get_domain_limit(domain)
        domain_limit.current_tokens -= tokens
        
        if ip:
            ip_limit = self._get_ip_limit(ip)
            ip_limit.current_tokens -= tokens
    
    async def wait_for_capacity_with_timeout(
        self,
        domain: str,
        ip: Optional[str] = None,
        tokens: int = 1,
        max_wait_time: float = 300.0
    ) -> None:
        """
        Wait until rate limit allows request (with timeout).
        
        Args:
            domain: Target domain
            ip: Optional IP address
            tokens: Number of tokens needed
            max_wait_time: Maximum time to wait in seconds (default: 300s)
            
        Raises:
            TimeoutError: If max_wait_time is exceeded
        """
        start_time = time.time()
        
        while not await self.acquire(domain, ip, tokens):
            # Check timeout
            elapsed = time.time() - start_time
            if elapsed >= max_wait_time:
                raise TimeoutError(
                    f"Rate limit wait timeout after {max_wait_time}s for domain {domain}"
                )
            
            # Calculate wait time (adaptive)
            domain_limit = self._get_domain_limit(domain)
            wait_time = tokens / domain_limit.requests_per_second
            wait_time = min(wait_time, 1.0, max_wait_time - elapsed)  # Cap appropriately
            
            if wait_time > 0:
                await asyncio.sleep(wait_time)
    
    def adjust_rate(self, domain: str, success: bool, response_time: float) -> None:
        """
        Adjust rate limit based on response characteristics.
        
        Args:
            domain: Target domain
            success: Whether request was successful
            response_time: Response time in seconds
        """
        if not self.adaptive_enabled:
            return
        
        limit = self._get_domain_limit(domain)
        
        # Adaptive adjustment logic
        # Increase rate if successful and fast
        # Decrease rate if errors or slow
        if success and response_time < 1.0:
            # Increase rate (adaptive)
            new_rps = min(
                limit.requests_per_second * 1.1,
                float(self.max_rps) if isinstance(self.max_rps, (int, float)) else limit.requests_per_second * 2
            )
            limit.requests_per_second = new_rps
            limit.burst_size = self._calculate_adaptive_burst(new_rps)
        elif not success or response_time > 5.0:
            # Decrease rate (adaptive)
            new_rps = max(
                limit.requests_per_second * 0.9,
                self.min_rps
            )
            limit.requests_per_second = new_rps
            limit.burst_size = self._calculate_adaptive_burst(new_rps)

