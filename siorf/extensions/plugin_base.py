"""
Plugin Base - Base class for SIORF plugins

Provides base plugin class that all plugins must inherit from.
"""

from typing import Optional, Dict, Any
from abc import ABC, abstractmethod

from siorf.utils.logger import Logger


class SIORFPlugin(ABC):
    """
    Base class for SIORF plugins.
    
    All plugins must inherit from this class and implement
    the required methods.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize plugin.
        
        Args:
            config: Plugin configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(f"{__name__}.{self.__class__.__name__}")
        self.enabled = True
        self.name = self.__class__.__name__
        self.version = "1.0.0"
        self.description = ""
    
    @abstractmethod
    def get_info(self) -> Dict[str, Any]:
        """
        Get plugin information.
        
        Returns:
            Plugin info dictionary
        """
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "enabled": self.enabled
        }
    
    def on_scan_start(self, scan_job: Any) -> None:
        """
        Called when a scan starts.
        
        Args:
            scan_job: ScanJob instance
        """
        pass
    
    def on_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Called for each HTTP request (can modify request).
        
        Args:
            request: Request dictionary
            
        Returns:
            Modified request dictionary or None to use original
        """
        return None
    
    def on_response(self, response: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Called for each HTTP response (can modify response).
        
        Args:
            response: Response dictionary
            
        Returns:
            Modified response dictionary or None to use original
        """
        return None
    
    def on_finding(self, finding: Dict[str, Any]) -> None:
        """
        Called when a vulnerability is found.
        
        Args:
            finding: Finding dictionary
        """
        pass
    
    def on_scan_complete(self, scan_job: Any) -> None:
        """
        Called when a scan completes.
        
        Args:
            scan_job: ScanJob instance
        """
        pass
    
    def enable(self) -> None:
        """Enable plugin."""
        self.enabled = True
        self.logger.info(f"Plugin {self.name} enabled")
    
    def disable(self) -> None:
        """Disable plugin."""
        self.enabled = False
        self.logger.info(f"Plugin {self.name} disabled")
    
    def configure(self, config: Dict[str, Any]) -> None:
        """
        Configure plugin.
        
        Args:
            config: Configuration dictionary
        """
        self.config.update(config)
        self.logger.info(f"Plugin {self.name} configured")

