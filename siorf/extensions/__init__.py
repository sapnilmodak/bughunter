"""
SIORF Extensions - Plugin system

Provides plugin management, base classes, loader, and event hooks.
"""

from .plugin_base import SIORFPlugin
from .plugin_manager import PluginManager
from .plugin_loader import PluginLoader
from .hooks import EventHooks

__all__ = ["SIORFPlugin", "PluginManager", "PluginLoader", "EventHooks"]

