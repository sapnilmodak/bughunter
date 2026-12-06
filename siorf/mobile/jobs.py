"""
The parsing work done inside the parser process (siorf/mobile/process.py).

A job takes the package bytes and the scan's budget and returns JSON-serializable
data. Values JSON cannot express (plist dates and blobs) arrive as strings.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict

from siorf.binary_analysis.exceptions import BinaryParseError
from siorf.mobile import ipa_analyzer
from siorf.mobile.limits import ParserError, ScanBudget
from siorf.mobile.parsers import AnalysisFailed, BudgetedAPKParser


def parse_apk(data: bytes, budget: ScanBudget) -> Dict[str, Any]:
    try:
        apk = asyncio.run(BudgetedAPKParser(budget).parse(data))
    except BinaryParseError as exc:
        budget.check_deadline()  # the parser wraps every error, the deadline too
        cause = exc.__cause__
        if isinstance(cause, MemoryError):
            raise cause
        if isinstance(cause, AnalysisFailed):
            raise ParserError(str(cause), cause.stages) from exc
        raise ParserError(str(exc)) from exc
    budget.check_deadline()
    return {
        "package_name": apk.package_name,
        "architecture": apk.architecture,
        "version_name": apk.version_name,
        "version_code": apk.version_code,
        "min_sdk": apk.min_sdk,
        "target_sdk": apk.target_sdk,
        "permissions": apk.permissions,
        "capabilities": apk.capabilities,
        "indicators": apk.indicators,
        "secrets": apk.secrets,
        "urls": apk.urls,
        "activities": apk.activities,
        "services": apk.services,
        "dex_file_count": len(apk.dex_files),
        "native_library_count": len(apk.native_libraries),
        "metadata": apk.metadata or {},
        "byte_limit_hit": budget.byte_limit_hit,
    }


def parse_ipa(data: bytes, budget: ScanBudget) -> Dict[str, Any]:
    try:
        return ipa_analyzer.analyze_sync(data, budget)
    except BinaryParseError as exc:
        raise ParserError(str(exc)) from exc
