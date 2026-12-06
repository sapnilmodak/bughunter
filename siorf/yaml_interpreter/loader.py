"""
Test Loader - YAML test loading

Discovers all YAML tests, loads from filesystem, indexes for fast lookup,
and filters by criteria. Zero hardcoded paths.
"""

import asyncio
import os
from typing import Optional, Dict, Any, List, Tuple
from pathlib import Path
from collections import defaultdict

from siorf.utils.logger import Logger
from .parser import YAMLParser
from .safe_execution import classify, execution_signature


class TestLoader:
    """
    Test loader for SIORF YAML tests.
    
    Recursive test discovery with efficient loading.
    Zero hardcoded paths - all adaptive.
    """
    
    def __init__(
        self,
        tests_dir: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize test loader.
        
        Args:
            tests_dir: Optional tests directory path (default: auto-detect)
        """
        self.logger = Logger.get_logger(__name__)
        self.config = config or {}
        
        # Auto-detect tests directory
        current = Path(__file__).parent
        root = current.parent.parent
        if tests_dir:
            candidates = [Path(tests_dir)]
        else:
            candidates = [
                current.parent / "tests",
                root / "tests",
                current.parent / "tests_yaml" / "tests",
                root / "tests_yaml" / "tests",
            ]

        configured_dirs = self.config.get("tests_dirs") or self.config.get("rule_dirs") or []
        if isinstance(configured_dirs, str):
            configured_dirs = [item.strip() for item in configured_dirs.split(",") if item.strip()]
        env_dirs = [
            item.strip()
            for item in os.getenv("SIORF_RULEPACK_DIRS", "").split(",")
            if item.strip()
        ]
        rulepack_root = Path(self.config.get("active_dir", os.getenv("SIORF_RULEPACK_ACTIVE_DIR", "storage/rulepacks/active")))
        candidates.extend(Path(item) for item in configured_dirs)
        candidates.extend(Path(item) for item in env_dirs)
        candidates.append(rulepack_root)

        self.tests_dirs: List[Path] = []
        seen: set[str] = set()
        for candidate in candidates:
            resolved = candidate.resolve() if candidate.exists() else candidate
            key = str(resolved)
            if key not in seen:
                self.tests_dirs.append(candidate)
                seen.add(key)
        self.tests_dir = self.tests_dirs[0]
        
        self.parser = YAMLParser()
        self.test_cache: Dict[str, Dict[str, Any]] = {}
        self.test_index: Dict[str, List[str]] = defaultdict(list)
        # Cache of discover()'s result per pattern, since every filter_by_*/
        # get_test_by_id/get_statistics call used to re-run discover() (a
        # full filesystem rglob across every configured rule directory)
        # on every single call — an N+1-style cost that scaled badly as the
        # ruleset grew. A TestLoader instance is always created fresh per
        # scan/request (see orchestrator.py, rulepacks.py router), so the
        # rule directories can't change files out from under a single
        # instance mid-use; call refresh_discovery() to force a re-scan if
        # ever needed within the same instance's lifetime.
        self._discover_cache: Dict[str, List[Path]] = {}

    def refresh_discovery(self) -> None:
        """Force the next discover() call (any pattern) to re-scan the filesystem."""
        self._discover_cache.clear()

    def discover(self, pattern: str = "*.yaml") -> List[Path]:
        """
        Discover all YAML test files.

        Args:
            pattern: File pattern to match (default: *.yaml)

        Returns:
            List of test file paths
        """
        cached = self._discover_cache.get(pattern)
        if cached is not None:
            return cached

        test_files: List[Path] = []
        for tests_dir in self.tests_dirs:
            if not tests_dir.exists():
                self.logger.debug(f"Tests directory not found: {tests_dir}")
                continue
            test_files.extend(tests_dir.rglob(pattern))

        deduped: List[Path] = []
        seen: set[str] = set()
        for test_file in test_files:
            key = str(test_file.resolve())
            if key not in seen:
                deduped.append(test_file)
                seen.add(key)

        test_files = deduped
        self.logger.info(f"Discovered {len(test_files)} test files across {len(self.tests_dirs)} rule directories")

        self._discover_cache[pattern] = test_files
        return test_files
    
    def executable_tests(self, pattern: str = "*.yaml") -> Tuple[List[Path], Dict[str, Any]]:
        """
        One file per distinct executable check, plus a truthful account of the
        rest: files that fail to load, files with nothing executable, and
        duplicates that would send the same requests.
        """
        files = sorted(self.discover(pattern), key=str)
        selected: List[Path] = []
        seen: set = set()
        report: Dict[str, Any] = {
            "discovered": len(files), "loaded": 0, "load_failed": 0, "load_errors": [],
            "not_executable": 0, "not_executable_reasons": {}, "duplicates": 0,
        }
        for path in files:
            try:
                test = self.load(path)
                kind, reason = classify(test)
                signature = execution_signature(test) if kind else ""
            except Exception as exc:  # noqa: BLE001
                report["load_failed"] += 1
                if len(report["load_errors"]) < 20:
                    report["load_errors"].append({"file": str(path), "error": str(exc)[:300]})
                continue
            report["loaded"] += 1
            if kind is None:
                report["not_executable"] += 1
                reasons = report["not_executable_reasons"]
                reasons[reason] = reasons.get(reason, 0) + 1
            elif signature in seen:
                report["duplicates"] += 1
            else:
                seen.add(signature)
                selected.append(path)
        report["unique_executable"] = len(selected)
        if report["load_failed"]:
            self.logger.warning(f"{report['load_failed']} of {len(files)} YAML tests failed to load")
        return selected, report

    def load(self, test_path: Path) -> Dict[str, Any]:
        """
        Load test from file.
        
        Args:
            test_path: Path to test file
            
        Returns:
            Test dictionary
        """
        # Check cache
        cache_key = str(test_path)
        if cache_key in self.test_cache:
            return self.test_cache[cache_key]
        
        try:
            # Parse YAML
            test = self.parser.parse(test_path)
            
            # Cache test
            self.test_cache[cache_key] = test
            
            # Index by category
            test_id = test.get("test", {}).get("id", "unknown")
            category = test.get("reporting", {}).get("category", "unknown")
            self.test_index[category].append(test_id)
            
            return test
            
        except Exception as e:
            self.logger.error(f"Failed to load test {test_path}: {e}")
            raise
    
    async def load_all(self, pattern: str = "*.yaml") -> List[Dict[str, Any]]:
        """
        Load all tests asynchronously.
        
        Args:
            pattern: File pattern to match
            
        Returns:
            List of test dictionaries
        """
        test_files = self.discover(pattern)
        
        # Load tests in parallel
        tasks = [self._load_async(path) for path in test_files]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out errors
        tests = [r for r in results if not isinstance(r, Exception)]
        
        self.logger.info(f"Loaded {len(tests)} tests")
        return tests
    
    async def _load_async(self, test_path: Path) -> Dict[str, Any]:
        """
        Async wrapper for load.
        
        Args:
            test_path: Path to test file
            
        Returns:
            Test dictionary
        """
        return self.load(test_path)
    
    def filter_by_category(self, category: str) -> List[Dict[str, Any]]:
        """
        Filter tests by category.
        
        Args:
            category: Category name
            
        Returns:
            List of test dictionaries
        """
        test_ids = set(self.test_index.get(category, []))
        if not test_ids:
            return []

        # Discover + load once, then match against the whole set of wanted
        # ids — rather than the previous re-discover()-and-rescan-every-file
        # loop for EACH test_id in this category (an O(ids x files)
        # filesystem walk instead of a single O(files) pass).
        tests = []
        for test_file in self.discover():
            try:
                test = self.load(test_file)
                if test.get("test", {}).get("id") in test_ids:
                    tests.append(test)
            except Exception:
                continue

        return tests
    
    def filter_by_family(self, family: str) -> List[Dict[str, Any]]:
        """
        Filter tests by family.
        
        Args:
            family: Family name (e.g., "xss", "sqli")
            
        Returns:
            List of test dictionaries
        """
        tests = []
        test_files = self.discover()
        
        for test_file in test_files:
            try:
                test = self.load(test_file)
                test_family = test.get("test", {}).get("family")
                if test_family == family:
                    tests.append(test)
            except Exception:
                continue
        
        return tests
    
    def filter_by_priority(self, priority: str) -> List[Dict[str, Any]]:
        """
        Filter tests by priority.
        
        Args:
            priority: Priority level (P0, P1, etc.)
            
        Returns:
            List of test dictionaries
        """
        tests = []
        test_files = self.discover()
        
        for test_file in test_files:
            try:
                test = self.load(test_file)
                test_priority = test.get("test", {}).get("priority", "P0")
                if test_priority == priority:
                    tests.append(test)
            except Exception:
                continue
        
        return tests
    
    def get_test_by_id(self, test_id: str) -> Optional[Dict[str, Any]]:
        """
        Get test by ID.
        
        Args:
            test_id: Test identifier
            
        Returns:
            Test dictionary or None
        """
        test_files = self.discover()
        
        for test_file in test_files:
            try:
                test = self.load(test_file)
                if test.get("test", {}).get("id") == test_id:
                    return test
            except Exception:
                continue
        
        return None
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get test statistics.
        
        Returns:
            Statistics dictionary
        """
        test_files = self.discover()
        
        stats = {
            "total_tests": len(test_files),
            "categories": {},
            "families": {},
            "priorities": {}
        }
        
        for test_file in test_files:
            try:
                test = self.load(test_file)
                test_section = test.get("test", {})
                
                # Count by category
                category = test.get("reporting", {}).get("category", "unknown")
                stats["categories"][category] = stats["categories"].get(category, 0) + 1
                
                # Count by family
                family = test_section.get("family", "unknown")
                stats["families"][family] = stats["families"].get(family, 0) + 1
                
                # Count by priority
                priority = test_section.get("priority", "P0")
                stats["priorities"][priority] = stats["priorities"].get(priority, 0) + 1
                
            except Exception:
                continue
        
        return stats
