"""
Plugin Manager - Plugin lifecycle management

Provides plugin registration, enabling/disabling, configuration,
and event dispatching.
"""

from typing import Dict, Any, List, Optional
from pathlib import Path

from siorf.utils.logger import Logger
from .plugin_base import SIORFPlugin
from .plugin_loader import PluginLoader
from .hooks import EventHooks, HookType


class PluginManager:
    """
    Plugin manager for SIORF.
    
    Manages plugin lifecycle, registration, and event dispatching.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize plugin manager.
        
        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Plugin storage
        self.plugins: Dict[str, SIORFPlugin] = {}
        self.enabled_plugins: Dict[str, SIORFPlugin] = {}
        
        # Plugin loader
        plugin_dir = self.config.get("plugin_directory", "plugins")
        self.loader = PluginLoader(plugin_directory=plugin_dir,
                                   sha256_allowlist=self.config.get("sha256_allowlist"))
        
        # Event hooks
        self.hooks = EventHooks()
        
        # Auto-load plugins if enabled
        if self.config.get("auto_load", True):
            self.load_plugins_from_directory()
    
    def register_plugin(self, plugin: SIORFPlugin) -> bool:
        """
        Register a plugin.
        
        Args:
            plugin: Plugin instance
            
        Returns:
            True if registered successfully
        """
        if not isinstance(plugin, SIORFPlugin):
            self.logger.error(f"Invalid plugin: {plugin}")
            return False
        
        plugin_name = plugin.name
        
        if plugin_name in self.plugins:
            self.logger.warning(f"Plugin {plugin_name} already registered, replacing")
        
        self.plugins[plugin_name] = plugin
        
        # Register hooks if plugin is enabled
        if plugin.enabled:
            self._register_plugin_hooks(plugin)
            self.enabled_plugins[plugin_name] = plugin
        
        self.logger.info(f"Registered plugin: {plugin_name}")
        
        return True
    
    def _register_plugin_hooks(self, plugin: SIORFPlugin) -> None:
        """Register plugin event hooks."""
        if hasattr(plugin, 'on_scan_start'):
            self.hooks.register(HookType.SCAN_START, plugin.on_scan_start)
        if hasattr(plugin, 'on_request'):
            self.hooks.register(HookType.REQUEST, plugin.on_request)
        if hasattr(plugin, 'on_response'):
            self.hooks.register(HookType.RESPONSE, plugin.on_response)
        if hasattr(plugin, 'on_finding'):
            self.hooks.register(HookType.FINDING, plugin.on_finding)
        if hasattr(plugin, 'on_scan_complete'):
            self.hooks.register(HookType.SCAN_COMPLETE, plugin.on_scan_complete)
    
    def unregister_plugin(self, plugin_name: str) -> bool:
        """
        Unregister a plugin.
        
        Args:
            plugin_name: Plugin name
            
        Returns:
            True if unregistered successfully
        """
        if plugin_name not in self.plugins:
            self.logger.warning(f"Plugin {plugin_name} not registered")
            return False
        
        plugin = self.plugins[plugin_name]
        
        # Unregister hooks
        if plugin.enabled:
            self._unregister_plugin_hooks(plugin)
            if plugin_name in self.enabled_plugins:
                del self.enabled_plugins[plugin_name]
        
        del self.plugins[plugin_name]
        
        self.logger.info(f"Unregistered plugin: {plugin_name}")
        
        return True
    
    def _unregister_plugin_hooks(self, plugin: SIORFPlugin) -> None:
        """Unregister plugin event hooks."""
        if hasattr(plugin, 'on_scan_start'):
            self.hooks.unregister(HookType.SCAN_START, plugin.on_scan_start)
        if hasattr(plugin, 'on_request'):
            self.hooks.unregister(HookType.REQUEST, plugin.on_request)
        if hasattr(plugin, 'on_response'):
            self.hooks.unregister(HookType.RESPONSE, plugin.on_response)
        if hasattr(plugin, 'on_finding'):
            self.hooks.unregister(HookType.FINDING, plugin.on_finding)
        if hasattr(plugin, 'on_scan_complete'):
            self.hooks.unregister(HookType.SCAN_COMPLETE, plugin.on_scan_complete)
    
    def enable_plugin(self, plugin_name: str) -> bool:
        """
        Enable a plugin.
        
        Args:
            plugin_name: Plugin name
            
        Returns:
            True if enabled successfully
        """
        if plugin_name not in self.plugins:
            self.logger.warning(f"Plugin {plugin_name} not found")
            return False
        
        plugin = self.plugins[plugin_name]
        plugin.enable()
        
        if plugin_name not in self.enabled_plugins:
            self._register_plugin_hooks(plugin)
            self.enabled_plugins[plugin_name] = plugin
        
        self.logger.info(f"Enabled plugin: {plugin_name}")
        
        return True
    
    def disable_plugin(self, plugin_name: str) -> bool:
        """
        Disable a plugin.
        
        Args:
            plugin_name: Plugin name
            
        Returns:
            True if disabled successfully
        """
        if plugin_name not in self.plugins:
            self.logger.warning(f"Plugin {plugin_name} not found")
            return False
        
        plugin = self.plugins[plugin_name]
        plugin.disable()
        
        if plugin_name in self.enabled_plugins:
            self._unregister_plugin_hooks(plugin)
            del self.enabled_plugins[plugin_name]
        
        self.logger.info(f"Disabled plugin: {plugin_name}")
        
        return True
    
    def configure_plugin(self, plugin_name: str, config: Dict[str, Any]) -> bool:
        """
        Configure a plugin.
        
        Args:
            plugin_name: Plugin name
            config: Configuration dictionary
            
        Returns:
            True if configured successfully
        """
        if plugin_name not in self.plugins:
            self.logger.warning(f"Plugin {plugin_name} not found")
            return False
        
        plugin = self.plugins[plugin_name]
        plugin.configure(config)
        
        self.logger.info(f"Configured plugin: {plugin_name}")
        
        return True
    
    def get_plugin(self, plugin_name: str) -> Optional[SIORFPlugin]:
        """
        Get plugin by name.
        
        Args:
            plugin_name: Plugin name
            
        Returns:
            Plugin instance or None
        """
        return self.plugins.get(plugin_name)
    
    def list_plugins(self) -> List[Dict[str, Any]]:
        """
        List all plugins.
        
        Returns:
            List of plugin info dictionaries
        """
        return [
            plugin.get_info()
            for plugin in self.plugins.values()
        ]
    
    def load_plugins_from_directory(self, directory: Optional[str] = None) -> int:
        """
        Load plugins from directory.
        
        Args:
            directory: Optional directory path
            
        Returns:
            Number of plugins loaded
        """
        plugins = self.loader.load_plugins_from_directory(directory)
        
        loaded_count = 0
        for plugin in plugins:
            if self.register_plugin(plugin):
                loaded_count += 1
        
        self.logger.info(f"Loaded {loaded_count} plugins from directory")
        
        return loaded_count
    
    async def dispatch_scan_start(self, scan_job: Any) -> None:
        """Dispatch scan start event."""
        await self.hooks.dispatch(HookType.SCAN_START, scan_job)
    
    async def dispatch_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Dispatch request event (can modify request)."""
        return await self.hooks.dispatch(HookType.REQUEST, request)
    
    async def dispatch_response(self, response: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Dispatch response event (can modify response)."""
        return await self.hooks.dispatch(HookType.RESPONSE, response)
    
    async def dispatch_finding(self, finding: Dict[str, Any]) -> None:
        """Dispatch finding event."""
        await self.hooks.dispatch(HookType.FINDING, finding)
    
    async def dispatch_scan_complete(self, scan_job: Any) -> None:
        """Dispatch scan complete event."""
        await self.hooks.dispatch(HookType.SCAN_COMPLETE, scan_job)

