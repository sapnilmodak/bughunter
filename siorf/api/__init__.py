"""
API Module - REST API and Web UI

Provides FastAPI-based REST API and web interface for SIORF.
"""

from .server import create_app

__all__ = ["create_app"]

