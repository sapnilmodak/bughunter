"""
Target Handler - Multi-target scan handler

Handles multiple targets, parsing, prioritization, and progress tracking.
Zero hardcoded target handling - all adaptive.
"""

import json
import yaml
import re
import time
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse
from dataclasses import dataclass

from siorf.utils.logger import Logger


@dataclass
class Target:
    """Represents a scan target"""
    url: str
    domain: str
    priority: int
    metadata: Dict[str, Any]


class TargetHandler:
    """
    Target handler for SIORF.
    
    Handles multiple targets with parsing and prioritization.
    Zero hardcoded target handling - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize target handler.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Target storage
        self.targets: List[Target] = []
        self.current_index = 0
        
        # Progress tracking
        self.scan_progress: Dict[str, Dict[str, Any]] = {}
        
        # HackerOne scope validation
        hackerone_config = self.config.get("hackerone", {})
        if hackerone_config.get("enabled", False):
            from siorf.utils.scope_validator import ScopeValidator
            scope_config = hackerone_config.get("scope", {})
            if scope_config:
                self.scope_validator = ScopeValidator(config={"scope": scope_config})
                self.scope_validator.config["hackerone_mode"] = True
            else:
                self.scope_validator = None
        else:
            self.scope_validator = None
    
    def load_targets(self, target_spec: Any) -> List[Target]:
        """
        Load targets from specification.
        
        Args:
            target_spec: Target specification (URL, list, file path, etc.)
            
        Returns:
            List of Target instances
        """
        targets = []
        
        if isinstance(target_spec, str):
            # Single URL or file path
            if target_spec.startswith(("http://", "https://")):
                targets.append(self._create_target(target_spec))
            else:
                # File path
                targets.extend(self.parse_target_file(target_spec))
        
        elif isinstance(target_spec, list):
            # List of URLs or targets
            for item in target_spec:
                if isinstance(item, str):
                    targets.append(self._create_target(item))
                elif isinstance(item, dict):
                    targets.append(self._create_target_from_dict(item))
        
        elif isinstance(target_spec, dict):
            # Dictionary specification
            targets.append(self._create_target_from_dict(target_spec))
        
        # Prioritize targets
        targets = self.prioritize_targets(targets)
        
        self.targets = targets
        return targets
    
    def parse_target_file(self, file_path: str) -> List[Target]:
        """
        Parse target file.
        
        Args:
            file_path: Path to target file
            
        Returns:
            List of Target instances
        """
        targets = []
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Detect file format
            if file_path.endswith(('.json', '.JSON')):
                data = json.loads(content)
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, str):
                            targets.append(self._create_target(item))
                        elif isinstance(item, dict):
                            targets.append(self._create_target_from_dict(item))
                elif isinstance(data, dict):
                    targets.append(self._create_target_from_dict(data))
            
            elif file_path.endswith(('.yaml', '.yml', '.YAML', '.YML')):
                data = yaml.safe_load(content)
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, str):
                            targets.append(self._create_target(item))
                        elif isinstance(item, dict):
                            targets.append(self._create_target_from_dict(item))
                elif isinstance(data, dict):
                    targets.append(self._create_target_from_dict(data))
            
            else:
                # Plain text file (one URL per line)
                for line in content.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        if line.startswith(("http://", "https://")):
                            targets.append(self._create_target(line))
                        else:
                            # Try to construct URL
                            if '.' in line:
                                targets.append(self._create_target(f"https://{line}"))
        
        except Exception as e:
            self.logger.error(f"Failed to parse target file {file_path}: {e}")
        
        return targets
    
    def prioritize_targets(self, targets: List[Target]) -> List[Target]:
        """
        Prioritize targets.
        
        Args:
            targets: List of Target instances
            
        Returns:
            Prioritized list of targets
        """
        # Sort by priority (higher first)
        targets.sort(key=lambda t: t.priority, reverse=True)
        
        return targets
    
    def get_next_target(self) -> Optional[Target]:
        """
        Get next target to scan.
        
        Returns:
            Target instance or None
        """
        if self.current_index >= len(self.targets):
            return None
        
        target = self.targets[self.current_index]
        self.current_index += 1
        
        return target
    
    def update_progress(
        self,
        target: Target,
        status: str,
        findings_count: int = 0
    ) -> None:
        """
        Update scan progress for target.
        
        Args:
            target: Target instance
            status: Scan status
            findings_count: Number of findings
        """
        self.scan_progress[target.url] = {
            "status": status,
            "findings_count": findings_count,
            # `time` is imported at module scope (never a builtin), so
            # `'time' in __builtins__` was always False when this module is
            # imported normally — every progress update silently recorded
            # timestamp=0 instead of the real time.
            "timestamp": time.time()
        }
    
    def _create_target(self, url: str) -> Optional[Target]:
        """
        Create target from URL.
        
        Args:
            url: Target URL
            
        Returns:
            Target instance or None if out of scope
        """
        # HackerOne: Validate scope before creating target
        if self.scope_validator:
            allowed, reason = self.scope_validator.validate_url(url)
            if not allowed:
                self.logger.warning(f"Target out of scope: {url} - {reason}")
                return None  # Skip out-of-scope targets
        
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        
        # Calculate priority (algorithmic)
        priority = self._calculate_priority(url, domain)
        
        return Target(
            url=url,
            domain=domain,
            priority=priority,
            metadata={"source": "url"}
        )
    
    def _create_target_from_dict(self, target_dict: Dict[str, Any]) -> Target:
        """
        Create target from dictionary.
        
        Args:
            target_dict: Target dictionary
            
        Returns:
            Target instance
        """
        url = target_dict.get("url", target_dict.get("target", ""))
        priority = target_dict.get("priority", 5)
        metadata = target_dict.get("metadata", {})
        
        parsed = urlparse(url)
        domain = parsed.netloc or parsed.path
        
        return Target(
            url=url,
            domain=domain,
            priority=priority,
            metadata=metadata
        )
    
    def _calculate_priority(self, url: str, domain: str) -> int:
        """
        Calculate target priority (algorithmic).
        
        Args:
            url: Target URL
            domain: Target domain
            
        Returns:
            Priority score (1-10)
        """
        priority = 5  # Default
        
        # Increase priority for specific domains (algorithmic patterns)
        if any(keyword in domain.lower() for keyword in ["api", "admin", "test"]):
            priority += 1
        
        # Increase priority for HTTPS
        if url.startswith("https://"):
            priority += 1
        
        # Decrease priority for localhost
        if "localhost" in domain or "127.0.0.1" in domain:
            priority -= 2
        
        return max(1, min(10, priority))

