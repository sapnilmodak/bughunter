"""
Plugin Loader - Dynamic plugin loading

Provides dynamic loading of plugins from files and directories.
"""

import hashlib
import importlib
import importlib.util
import inspect
from pathlib import Path
from typing import List, Optional, Dict, Any

from siorf.utils.logger import Logger
from .marketplace import parse_allowlist
from .plugin_base import SIORFPlugin


class PluginLoader:
    """
    Plugin loader for SIORF.
    
    Loads plugins dynamically from files and directories.
    """
    
    def __init__(self, plugin_directory: Optional[str] = None, sha256_allowlist: Optional[Any] = None):
        """
        Initialize plugin loader.

        Args:
            plugin_directory: Directory containing plugins
            sha256_allowlist: When not None, only files whose SHA-256 is listed are executed
        """
        self.logger = Logger.get_logger(__name__)
        self.sha256_allowlist = parse_allowlist(sha256_allowlist)
        self.plugin_directory = Path(plugin_directory) if plugin_directory else Path("plugins")
        self.plugin_directory.mkdir(parents=True, exist_ok=True)
    
    def load_plugin(self, plugin_path: str) -> Optional[SIORFPlugin]:
        """
        Load a plugin from file.
        
        Args:
            plugin_path: Path to plugin file
            
        Returns:
            Plugin instance or None
        """
        try:
            # Load module
            spec = importlib.util.spec_from_file_location("plugin_module", plugin_path)
            if not spec or not spec.loader:
                self.logger.error(f"Failed to load plugin from {plugin_path}")
                return None
            
            # Read once, then check and execute those same bytes (no stale .pyc, no swap in between).
            source = Path(plugin_path).read_bytes()
            if self.sha256_allowlist is not None:
                digest = hashlib.sha256(source).hexdigest()
                if digest not in self.sha256_allowlist:
                    self.logger.error(f"Refused plugin {plugin_path}: SHA-256 {digest} is not in the allowlist")
                    return None

            module = importlib.util.module_from_spec(spec)
            exec(compile(source, str(plugin_path), "exec"), module.__dict__)

            # Find plugin class
            plugin_class = None
            for name, obj in inspect.getmembers(module):
                if (inspect.isclass(obj) and 
                    issubclass(obj, SIORFPlugin) and 
                    obj != SIORFPlugin):
                    plugin_class = obj
                    break
            
            if not plugin_class:
                self.logger.error(f"No plugin class found in {plugin_path}")
                return None
            
            # Instantiate plugin
            plugin = plugin_class()
            self.logger.info(f"Loaded plugin: {plugin.name}")
            
            return plugin
            
        except Exception as e:
            self.logger.error(f"Failed to load plugin from {plugin_path}: {e}")
            return None
    
    def load_plugins_from_directory(self, directory: Optional[str] = None) -> List[SIORFPlugin]:
        """
        Load all plugins from directory.
        
        Args:
            directory: Optional directory path (uses default if None)
            
        Returns:
            List of plugin instances
        """
        import importlib.util
        
        plugins = []
        plugin_dir = Path(directory) if directory else self.plugin_directory
        
        if not plugin_dir.exists():
            self.logger.warning(f"Plugin directory does not exist: {plugin_dir}")
            return plugins
        
        # Load Python files
        for plugin_file in plugin_dir.glob("*.py"):
            if plugin_file.name == "__init__.py":
                continue
            
            plugin = self.load_plugin(str(plugin_file))
            if plugin:
                plugins.append(plugin)
        
        self.logger.info(f"Loaded {len(plugins)} plugins from {plugin_dir}")
        
        return plugins
    
    def load_plugin_from_module(self, module_name: str) -> Optional[SIORFPlugin]:
        """
        Load plugin from Python module.
        
        Args:
            module_name: Module name (e.g., "siorf.extensions.plugins.my_plugin")
            
        Returns:
            Plugin instance or None
        """
        try:
            module = importlib.import_module(module_name)
            
            # Find plugin class
            plugin_class = None
            for name, obj in inspect.getmembers(module):
                if (inspect.isclass(obj) and 
                    issubclass(obj, SIORFPlugin) and 
                    obj != SIORFPlugin):
                    plugin_class = obj
                    break
            
            if not plugin_class:
                self.logger.error(f"No plugin class found in {module_name}")
                return None
            
            # Instantiate plugin
            plugin = plugin_class()
            self.logger.info(f"Loaded plugin: {plugin.name}")
            
            return plugin
            
        except Exception as e:
            self.logger.error(f"Failed to load plugin from {module_name}: {e}")
            return None

