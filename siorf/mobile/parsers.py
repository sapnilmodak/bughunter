"""
The shared binary_analysis parsers, bound to one scan's byte budget and deadline.
"""

from __future__ import annotations

import zipfile
from typing import Any, Dict, List, Optional

from siorf.binary_analysis.parsers.apk_parser import APKParser
from siorf.binary_analysis.parsers.universal_parser import UniversalArtifactParser
from siorf.mobile.limits import ScanBudget


class AnalysisFailed(Exception):
    """The shared engine could not analyze the APK."""

    def __init__(self, error: str, stages: List[Dict[str, Any]]) -> None:
        super().__init__(error)
        self.stages = stages


class BudgetedAPKParser(APKParser):
    def __init__(self, budget: ScanBudget) -> None:
        super().__init__()
        self.budget = budget

    def _safe_zip_read(self, zip_file: zipfile.ZipFile, name: str) -> Optional[bytes]:
        return self.budget.read(zip_file, name, self.MAX_ZIP_ENTRY_SIZE)

    @staticmethod
    def _manifest_info(report: Dict[str, Any]) -> Dict[str, Any]:
        # The first thing parse() does with the report: stop here, before any
        # further extraction, when the analysis failed.
        if report.get("status") == "failed":
            raise AnalysisFailed(str(report.get("error")), report.get("stages") or [])
        return APKParser._manifest_info(report)


class BudgetedArtifactParser(UniversalArtifactParser):
    def __init__(self, budget: ScanBudget) -> None:
        super().__init__()
        self.budget = budget

    def _safe_zip_read(self, zip_file: zipfile.ZipFile, name: str) -> Optional[bytes]:
        return self.budget.read(zip_file, name)
