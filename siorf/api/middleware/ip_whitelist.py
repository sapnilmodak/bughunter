"""
IP Whitelisting Middleware - IP allowlist/blocklist enforcement

Supports CIDR notation and per-user IP restrictions.
"""

from typing import Optional, List, Dict
from fastapi import Request, HTTPException, status
from ipaddress import ip_address, ip_network
import re

from siorf.utils.logger import Logger
from siorf.storage.database_factory import create_database


class IPWhitelistMiddleware:
    """
    Middleware for IP whitelisting and blacklisting.
    """
    
    def __init__(self, config: Optional[Dict] = None):
        """
        Initialize IP whitelist middleware.
        
        Args:
            config: Optional configuration
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Global allowlist/blocklist
        self.global_allowlist: List[str] = self.config.get("global_allowlist", [])
        self.global_blocklist: List[str] = self.config.get("global_blocklist", [])
        
        # Compile patterns for faster matching
        self._compile_patterns()
    
    def _compile_patterns(self):
        """Compile IP patterns for faster matching."""
        self.allowlist_networks = []
        self.blocklist_networks = []
        
        for pattern in self.global_allowlist:
            try:
                if "/" in pattern:
                    self.allowlist_networks.append(ip_network(pattern, strict=False))
                else:
                    self.allowlist_networks.append(ip_address(pattern))
            except ValueError:
                self.logger.warning(f"Invalid allowlist pattern: {pattern}")
        
        for pattern in self.global_blocklist:
            try:
                if "/" in pattern:
                    self.blocklist_networks.append(ip_network(pattern, strict=False))
                else:
                    self.blocklist_networks.append(ip_address(pattern))
            except ValueError:
                self.logger.warning(f"Invalid blocklist pattern: {pattern}")
    
    def _matches_pattern(self, ip: str, patterns: List) -> bool:
        """
        Check if IP matches any pattern.
        
        Args:
            ip: IP address
            patterns: List of IP addresses or networks
            
        Returns:
            True if matches
        """
        try:
            ip_obj = ip_address(ip)
            for pattern in patterns:
                if isinstance(pattern, ip_network):
                    if ip_obj in pattern:
                        return True
                else:
                    if ip_obj == pattern:
                        return True
        except ValueError:
            return False
        
        return False
    
    async def check_ip(self, request: Request, user_id: Optional[str] = None) -> bool:
        """
        Check if IP is allowed.
        
        Args:
            request: FastAPI request
            user_id: Optional user ID for per-user restrictions
            
        Returns:
            True if allowed, False if blocked
        """
        # Get client IP
        client_ip = self._get_client_ip(request)
        
        if not client_ip:
            self.logger.warning("Could not determine client IP")
            return True  # Allow if IP cannot be determined
        
        # Check global blocklist first
        if self._matches_pattern(client_ip, self.blocklist_networks):
            self.logger.warning(f"IP {client_ip} is in blocklist")
            return False
        
        # Check global allowlist
        if self.global_allowlist:
            if not self._matches_pattern(client_ip, self.allowlist_networks):
                self.logger.warning(f"IP {client_ip} is not in allowlist")
                return False
        
        # Check per-user restrictions
        if user_id:
            user_allowed = await self._check_user_ip_restrictions(user_id, client_ip)
            if not user_allowed:
                self.logger.warning(f"IP {client_ip} not allowed for user {user_id}")
                return False
        
        return True
    
    async def _check_user_ip_restrictions(self, user_id: str, ip: str) -> bool:
        """
        Check user-specific IP restrictions.
        
        Args:
            user_id: User ID
            ip: IP address
            
        Returns:
            True if allowed
        """
        try:
            db = create_database()
            
            # Get user IP restrictions
            restrictions = await db.fetchall(
                "SELECT ip_pattern, type FROM ip_restrictions WHERE user_id = ?",
                (user_id,)
            )
            
            if not restrictions:
                return True  # No restrictions = allowed
            
            # Check each restriction
            for restriction in restrictions:
                pattern = restriction.get("ip_pattern")
                restriction_type = restriction.get("type")  # "allow" or "block"
                
                if self._matches_pattern(ip, [pattern]):
                    if restriction_type == "block":
                        return False
                    elif restriction_type == "allow":
                        return True
            
            # If we have restrictions but no match, default to block
            # (unless there's an explicit allow)
            has_allow = any(r.get("type") == "allow" for r in restrictions)
            return has_allow
            
        except Exception as e:
            self.logger.error(f"Failed to check user IP restrictions: {e}")
            return True  # Allow on error
    
    def _get_client_ip(self, request: Request) -> Optional[str]:
        """
        Get client IP address from request.
        
        Args:
            request: FastAPI request
            
        Returns:
            Client IP address or None
        """
        # Check X-Forwarded-For header (for proxies)
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            # Take first IP in chain
            return forwarded_for.split(",")[0].strip()
        
        # Check X-Real-IP header
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()
        
        # Use direct client IP
        if request.client:
            return request.client.host
        
        return None


async def ip_whitelist_middleware(request: Request, call_next):
    """
    FastAPI middleware for IP whitelisting.
    
    Args:
        request: FastAPI request
        call_next: Next middleware/route handler
        
    Returns:
        Response
    """
    # Skip for certain paths (health checks, etc.)
    skip_paths = ["/health", "/api/v1/health", "/docs", "/openapi.json"]
    if any(request.url.path.startswith(path) for path in skip_paths):
        return await call_next(request)
    
    # Get user ID from token if available
    user_id = None
    try:
        from siorf.api.auth.jwt_handler import verify_token
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ")[1]
            payload = verify_token(token, token_type="access")
            user_id = payload.get("sub")
    except:
        pass
    
    # Check IP
    middleware = IPWhitelistMiddleware()
    allowed = await middleware.check_ip(request, user_id)
    
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="IP address not allowed"
        )
    
    return await call_next(request)

