"""
Kill switch for autonomous mode.

Provides a global kill switch to disable autonomous operations.
"""

import os
from typing import Optional

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)


class KillSwitch:
    """
    Kill switch for autonomous mode.
    
    Provides a way to globally disable autonomous operations
    for safety or maintenance.
    """
    
    def __init__(self):
        """Initialize kill switch."""
        self.logger = Logger.get_logger(__name__)
        self._enabled = self._load_from_env()
    
    def _load_from_env(self) -> bool:
        """Load enabled state from environment variable."""
        env_value = os.getenv("AUTONOMOUS_MODE_ENABLED", "true").lower()
        return env_value in ("true", "1", "yes", "on")
    
    def is_enabled(self) -> bool:
        """
        Check if autonomous mode is enabled.
        
        Returns:
            True if autonomous mode is enabled
        """
        return self._enabled
    
    def enable(self) -> None:
        """Enable autonomous mode."""
        self._enabled = True
        self.logger.warning("Autonomous mode ENABLED")
    
    def disable(self) -> None:
        """Disable autonomous mode."""
        self._enabled = False
        self.logger.warning("Autonomous mode DISABLED - all autonomous operations stopped")
    
    def check(self) -> bool:
        """
        Check if autonomous operations are allowed.
        
        Returns:
            True if allowed, False if disabled
            
        Raises:
            AutonomousModeDisabledError: If autonomous mode is disabled
        """
        if not self._enabled:
            raise AutonomousModeDisabledError(
                "Autonomous mode is disabled. Enable via API or environment variable."
            )
        return True


class AutonomousModeDisabledError(Exception):
    """Exception raised when autonomous mode is disabled."""
    pass


# Global kill switch instance
_kill_switch: Optional[KillSwitch] = None


def get_kill_switch() -> KillSwitch:
    """
    Get global kill switch instance.
    
    Returns:
        KillSwitch instance
    """
    global _kill_switch
    if _kill_switch is None:
        _kill_switch = KillSwitch()
    return _kill_switch

