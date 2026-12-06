"""
Event Hooks - Event hook system for plugins

Provides event hooks that plugins can register to.
"""

from typing import Dict, Any, List, Callable, Optional
from enum import Enum

from siorf.utils.logger import Logger


class HookType(Enum):
    """Hook type enumeration"""
    SCAN_START = "scan_start"
    REQUEST = "request"
    RESPONSE = "response"
    FINDING = "finding"
    SCAN_COMPLETE = "scan_complete"


class EventHooks:
    """
    Event hook system for SIORF plugins.
    
    Manages event hooks and dispatches events to registered plugins.
    """
    
    def __init__(self):
        """Initialize event hooks."""
        self.logger = Logger.get_logger(__name__)
        self.hooks: Dict[HookType, List[Callable]] = {
            hook_type: [] for hook_type in HookType
        }
    
    def register(self, hook_type: HookType, callback: Callable) -> None:
        """
        Register a hook callback.
        
        Args:
            hook_type: Type of hook
            callback: Callback function
        """
        if callback not in self.hooks[hook_type]:
            self.hooks[hook_type].append(callback)
            self.logger.debug(f"Registered {hook_type.value} hook")
    
    def unregister(self, hook_type: HookType, callback: Callable) -> None:
        """
        Unregister a hook callback.
        
        Args:
            hook_type: Type of hook
            callback: Callback function
        """
        if callback in self.hooks[hook_type]:
            self.hooks[hook_type].remove(callback)
            self.logger.debug(f"Unregistered {hook_type.value} hook")
    
    async def dispatch(self, hook_type: HookType, *args, **kwargs) -> Optional[Any]:
        """
        Dispatch event to all registered hooks.
        
        Args:
            hook_type: Type of hook
            *args: Positional arguments
            **kwargs: Keyword arguments
            
        Returns:
            Result from hooks (for request/response hooks that can modify)
        """
        callbacks = self.hooks.get(hook_type, [])
        
        if not callbacks:
            return None
        
        result = None
        
        for callback in callbacks:
            try:
                # For request/response hooks, collect modifications
                if hook_type in [HookType.REQUEST, HookType.RESPONSE]:
                    hook_result = await self._call_hook(callback, *args, **kwargs)
                    if hook_result is not None:
                        result = hook_result
                else:
                    # For other hooks, just call
                    await self._call_hook(callback, *args, **kwargs)
            except Exception as e:
                self.logger.warning(f"Hook {hook_type.value} callback failed: {e}")
        
        return result
    
    async def _call_hook(self, callback: Callable, *args, **kwargs) -> Optional[Any]:
        """
        Call a hook callback (supports both sync and async).
        
        Args:
            callback: Callback function
            *args: Positional arguments
            **kwargs: Keyword arguments
            
        Returns:
            Callback result
        """
        import asyncio
        import inspect
        
        if inspect.iscoroutinefunction(callback):
            return await callback(*args, **kwargs)
        else:
            # Run sync callback in executor
            loop = asyncio.get_event_loop()
            return await loop.run_in_executor(None, lambda: callback(*args, **kwargs))
    
    def clear(self) -> None:
        """Clear all hooks."""
        for hook_type in HookType:
            self.hooks[hook_type].clear()
        self.logger.info("All hooks cleared")

