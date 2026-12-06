"""
IP Tracker - Single IP Enforcement

Tracks IP addresses used during testing to ensure only one IP is used,
per HackerOne guidelines.
"""

import asyncio
from typing import Optional, Set, List, Tuple
import aiohttp

from siorf.utils.logger import Logger


class IPTracker:
    """
    Tracks IP addresses used during testing.
    
    Per HackerOne rules: Avoid using multiple IP addresses during testing.
    """
    
    def __init__(self, config: Optional[dict] = None):
        """
        Initialize IP tracker.
        
        Args:
            config: Optional configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Tracked IPs
        self.used_ips: Set[str] = set()
        self.current_ip: Optional[str] = None
        self.ip_history: List[tuple[float, str]] = []  # (timestamp, ip)
        
        # Enforcement
        self.single_ip_only = self.config.get("single_ip_only", True)
        self.warn_on_change = self.config.get("warn_on_change", True)
        
        # IP detection service
        self.ip_detection_services = [
            "https://api.ipify.org",
            "https://icanhazip.com",
            "https://ifconfig.me/ip",
        ]
    
    async def get_current_ip(self) -> Optional[str]:
        """
        Get current public IP address.
        
        Returns:
            IP address string or None if detection fails
        """
        for service in self.ip_detection_services:
            try:
                async with aiohttp.ClientSession() as session:
                    async with session.get(service, timeout=aiohttp.ClientTimeout(total=5)) as response:
                        if response.status == 200:
                            ip = (await response.text()).strip()
                            if self._is_valid_ip(ip):
                                return ip
            except Exception as e:
                self.logger.debug(f"Failed to get IP from {service}: {e}")
                continue
        
        self.logger.warning("Could not determine current IP address")
        return None
    
    def _is_valid_ip(self, ip: str) -> bool:
        """
        Validate IP address format.
        
        Args:
            ip: IP address string
            
        Returns:
            True if valid IP format
        """
        import ipaddress
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    async def validate_single_ip(self) -> Tuple[bool, str]:
        """
        Validate that only one IP is being used.
        
        Returns:
            (is_valid, message) tuple
        """
        if not self.single_ip_only:
            return True, "Single IP enforcement disabled"
        
        current = await self.get_current_ip()
        
        if not current:
            return True, "Could not determine IP (continuing)"
        
        # First IP
        if self.current_ip is None:
            self.current_ip = current
            self.used_ips.add(current)
            self.logger.info(f"Initial IP detected: {current}")
            return True, f"Using IP: {current}"
        
        # IP changed
        if current != self.current_ip:
            self.used_ips.add(current)
            message = f"IP changed from {self.current_ip} to {current} - HackerOne violation risk!"
            
            if self.warn_on_change:
                self.logger.warning(message)
                return False, message
            else:
                # Update current IP
                self.current_ip = current
                return True, f"IP changed to: {current}"
        
        return True, f"Using consistent IP: {current}"
    
    def get_used_ips(self) -> Set[str]:
        """
        Get set of all IPs used.
        
        Returns:
            Set of IP addresses
        """
        return self.used_ips.copy()
    
    def get_current_ip_sync(self) -> Optional[str]:
        """
        Get current IP synchronously (cached).
        
        Returns:
            Current IP or None
        """
        return self.current_ip
    
    def reset(self) -> None:
        """Reset IP tracking."""
        self.used_ips.clear()
        self.current_ip = None
        self.ip_history.clear()
        self.logger.info("IP tracking reset")

