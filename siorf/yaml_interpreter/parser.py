"""
YAML Parser - YAML test file parser

Parses YAML test files, validates against SIORF schema, extracts test structure,
extracts parameters, and loads configuration. Zero hardcoded parsing rules.
"""

import yaml
from typing import Optional, Dict, Any, List
from pathlib import Path
import re

from siorf.utils.logger import Logger


class YAMLParser:
    """
    YAML parser for SIORF test files.
    
    Robust parsing with schema validation.
    Zero hardcoded parsing rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize YAML parser.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def parse(self, yaml_file: Path) -> Dict[str, Any]:
        """
        Parse YAML file.
        
        Args:
            yaml_file: Path to YAML file
            
        Returns:
            Parsed test dictionary
        """
        try:
            with open(yaml_file, 'r', encoding='utf-8') as f:
                raw_content = f.read()

            try:
                content = yaml.safe_load(raw_content)
            except yaml.YAMLError:
                sanitized_content = self._sanitize_content(raw_content)
                content = yaml.safe_load(sanitized_content)
            
            if not content:
                raise ValueError(f"Empty YAML file: {yaml_file}")
            
            # Validate structure
            if not self.validate(content):
                raise ValueError(f"Invalid YAML structure: {yaml_file}")
            
            self.logger.debug(f"Parsed YAML file: {yaml_file}")
            return content
            
        except yaml.YAMLError as e:
            self.logger.error(f"YAML parsing error in {yaml_file}: {e}")
            raise
        except Exception as e:
            self.logger.error(f"Error parsing {yaml_file}: {e}")
            raise

    def _sanitize_content(self, raw_content: str) -> str:
        """
        Repair common generated-YAML indentation defects so the runtime can
        execute the shipped test corpus without manually rewriting every file.
        """
        lines = raw_content.splitlines()
        sanitized_lines: List[str] = []
        pending_parent_indents: List[int] = []
        previous_key: Optional[str] = None
        previous_indent: Optional[int] = None
        previous_key_had_value = False
        key_pattern = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:(.*)$")

        for line in lines:
            stripped = line.lstrip(" ")
            indent = len(line) - len(stripped)

            if not stripped:
                sanitized_lines.append(line)
                continue

            while pending_parent_indents and indent <= pending_parent_indents[-1]:
                pending_parent_indents.pop()

            current_key = None
            current_value = None
            key_match = key_pattern.match(stripped)
            if key_match:
                current_key = key_match.group(1)
                current_value = key_match.group(2).strip()

                if pending_parent_indents and indent > pending_parent_indents[-1] + 2:
                    indent = pending_parent_indents[-1] + 2
                    line = f"{' ' * indent}{stripped}"

                if (
                    previous_key_had_value
                    and previous_indent is not None
                    and indent > previous_indent
                ):
                    indent = previous_indent
                    line = f"{' ' * indent}{stripped}"

            if (
                current_key
                and previous_key == current_key
                and previous_indent is not None
                and indent > previous_indent
            ):
                # Drop duplicate over-indented generated lines such as:
                # "include_dom_snapshot: true" followed by the same key again.
                continue

            sanitized_lines.append(line)
            previous_key = current_key
            previous_indent = indent if current_key else previous_indent
            previous_key_had_value = bool(current_key and current_value)

            if current_key and current_value == "":
                pending_parent_indents.append(indent)

        return "\n".join(sanitized_lines) + ("\n" if raw_content.endswith("\n") else "")
    
    def validate(self, test: Dict[str, Any]) -> bool:
        """
        Validate test schema.
        
        Args:
            test: Test dictionary
            
        Returns:
            True if valid
        """
        if not isinstance(test, dict):
            return False

        # Required top-level sections. Explicit http:/sequence: templates and
        # binary tests carry their own checks instead of payload/detection.
        required_sections = ["test", "target", "payload", "detection"]
        meta = test.get("test")
        if test.get("http") or test.get("sequence") or (
            isinstance(meta, dict) and meta.get("type") == "binary_analysis"
        ):
            required_sections = ["test", "target"]
        
        for section in required_sections:
            if section not in test:
                self.logger.warning(f"Missing required section: {section}")
                return False
        
        # Validate test section
        test_section = test.get("test", {})
        if not isinstance(test_section, dict):
            return False
        
        required_test_fields = ["id", "name", "description"]
        for field in required_test_fields:
            if field not in test_section:
                self.logger.warning(f"Missing required test field: {field}")
                return False
        
        # Validate target section
        target_section = test.get("target", {})
        if not isinstance(target_section, dict):
            return False
        
        if "endpoint" not in target_section:
            self.logger.warning("Missing required target field: endpoint")
            return False
        
        # Validate payload section
        payload_section = test.get("payload", {})
        if not isinstance(payload_section, dict):
            return False
        
        if "payload" in required_sections and "generator" not in payload_section:
            self.logger.warning("Missing required payload field: generator")
            return False
        
        # Validate detection section
        detection_section = test.get("detection", {})
        if not isinstance(detection_section, dict):
            return False
        
        return True
    
    def extract_parameters(self, test: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract parameters from test.
        
        Args:
            test: Test dictionary
            
        Returns:
            Dictionary of extracted parameters
        """
        params = {
            "endpoint": None,
            "method": None,
            "parameters": [],
            "generator": None,
            "context": None,
            "metrics": [],
            "thresholds": {}
        }
        
        # Extract target parameters
        target = test.get("target", {})
        params["endpoint"] = target.get("endpoint", "*")
        params["method"] = target.get("method", "*")
        params["parameters"] = target.get("parameters", ["*"])
        
        # Extract payload parameters
        payload = test.get("payload", {})
        params["generator"] = payload.get("generator")
        params["context"] = payload.get("context", "auto")
        
        # Extract detection parameters
        detection = test.get("detection", {})
        params["metrics"] = detection.get("metrics", [])
        params["thresholds"] = detection.get("thresholds", {})
        
        return params
    
    def extract_config(self, test: Dict[str, Any]) -> Dict[str, Any]:
        """
        Extract configuration from test.
        
        Args:
            test: Test dictionary
            
        Returns:
            Configuration dictionary
        """
        config = {}
        
        # Extract test metadata
        test_section = test.get("test", {})
        config["test_id"] = test_section.get("id")
        config["test_name"] = test_section.get("name")
        config["test_version"] = test_section.get("version", "1.0")
        config["family"] = test_section.get("family")
        config["subtype"] = test_section.get("subtype")
        config["priority"] = test_section.get("priority", "P0")
        
        # Extract payload config
        payload = test.get("payload", {})
        config["mutation"] = payload.get("mutation", {})
        config["waf_bypass"] = payload.get("waf_bypass", {})
        config["framework_detection"] = payload.get("framework_detection", {})
        
        # Extract detection config
        detection = test.get("detection", {})
        config["detection_mode"] = detection.get("mode", "multi-metric-intelligent")
        config["baseline"] = detection.get("baseline", {})
        config["multi_metric"] = detection.get("multi_metric", {})
        
        # Extract exploitation config
        exploitation = test.get("exploitation", {})
        config["exploitation_enabled"] = exploitation.get("enabled", True)
        config["exploitation_validation"] = exploitation.get("validation", {})
        config["poc"] = exploitation.get("poc", {})
        
        # Extract learning config
        learning = test.get("learning", {})
        config["learning_enabled"] = learning.get("enabled", True)
        config["pattern_recognition"] = learning.get("pattern_recognition", True)
        
        # Extract fuzzing config
        fuzzing = test.get("fuzzing", {})
        config["fuzzing_strategy"] = fuzzing.get("strategy", "intelligent")
        config["fuzzing_depth"] = fuzzing.get("depth", "unlimited")
        
        return config
