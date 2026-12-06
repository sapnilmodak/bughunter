"""
Discovery Layer Module

Discovers attack surface: HTML crawling, JS analysis, API inference, surface mapping.
"""

from .html_crawler import HTMLCrawler
from .js_analyzer import JSAnalyzer
from .api_inferencer import APIInferencer
from .surface_mapper import SurfaceMapper
from .auth_handler import AuthHandler
from .authenticated_dast import (
    build_authenticated_dast_export,
    build_login_replay_bundle,
    build_role_diff_evidence,
)

__all__ = [
    "HTMLCrawler",
    "JSAnalyzer",
    "APIInferencer",
    "SurfaceMapper",
    "AuthHandler",
    "build_authenticated_dast_export",
    "build_login_replay_bundle",
    "build_role_diff_evidence",
]

