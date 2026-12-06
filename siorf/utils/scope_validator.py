"""
Scope Validator - Allowlist enforcement

Provides comprehensive scope validation with domain/path matching,
wildcard/regex support, and safety enforcement. Zero hardcoded rules.
"""

import re
import json
import yaml
from typing import Optional, Dict, Any, List, Tuple
from urllib.parse import urlparse
from pathlib import Path

from .logger import Logger


class ScopeValidator:
    """
    Scope validator for SIORF.
    
    Provides allowlist/denylist enforcement with domain, path, port,
    and protocol validation. Zero hardcoded rules - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize scope validator.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        
        # Scope rules (adaptive, no hardcoded)
        self.allowed_domains: List[str] = []
        self.allowed_paths: List[str] = []
        self.excluded_paths: List[str] = []
        self.allowed_ports: List[int] = []
        self.allowed_protocols: List[str] = []
        
        # Compiled regex patterns (for performance)
        self._domain_patterns: List[re.Pattern] = []
        self._path_patterns: List[re.Pattern] = []
        self._exclude_patterns: List[re.Pattern] = []
        
        # Default behavior (adaptive)
        # Only deny by default if explicitly configured
        self.default_deny = self.config.get("default_deny", False)
        self.allow_subdomains = self.config.get("allow_subdomains", True)
        
        # HackerOne mode: subdomains are OUT of scope unless explicitly listed
        self.hackerone_mode = self.config.get("hackerone_mode", False)
        if self.hackerone_mode:
            self.allow_subdomains = False  # HackerOne rule: subdomains out of scope
        
        # Load initial scope if provided
        if "scope" in self.config:
            self.load_scope(self.config["scope"])
    
    def load_scope(self, scope: Dict[str, Any]) -> None:
        """
        Load scope rules from dictionary.
        
        Args:
            scope: Scope configuration dictionary
        """
        # Load domains
        if "domains" in scope:
            for domain in scope["domains"]:
                self.add_domain(domain)
        
        # Load paths
        if "paths" in scope:
            for path in scope["paths"]:
                self.add_path(path)
        
        # Load exclusions
        if "exclude" in scope:
            for path in scope["exclude"]:
                self.add_exclusion(path)
        
        # Load ports
        if "ports" in scope:
            self.allowed_ports = scope["ports"]
        
        # Load protocols
        if "protocols" in scope:
            self.allowed_protocols = scope["protocols"]
        
        # Compile patterns
        self._compile_patterns()
        
        self.logger.info(f"Loaded scope: {len(self.allowed_domains)} domains, {len(self.allowed_paths)} paths")
    
    def load_scope_file(self, file_path: str) -> None:
        """
        Load scope from file (JSON or YAML).
        
        Args:
            file_path: Path to scope file
        """
        path = Path(file_path)
        
        if not path.exists():
            raise FileNotFoundError(f"Scope file not found: {file_path}")
        
        try:
            with open(path, 'r', encoding='utf-8') as f:
                if path.suffix.lower() in ['.yaml', '.yml']:
                    scope = yaml.safe_load(f)
                else:
                    scope = json.load(f)
            
            self.load_scope(scope)
            self.logger.info(f"Loaded scope from file: {file_path}")
            
        except Exception as e:
            self.logger.error(f"Failed to load scope file {file_path}: {e}")
            raise
    
    def add_domain(self, domain: str) -> None:
        """
        Add allowed domain (supports wildcards and regex).
        
        Args:
            domain: Domain pattern (e.g., "example.com", "*.example.com", "/regex/")
        """
        if domain not in self.allowed_domains:
            self.allowed_domains.append(domain)
            self._compile_patterns()
    
    def add_path(self, path: str) -> None:
        """
        Add allowed path (supports wildcards and regex).
        
        Args:
            path: Path pattern (e.g., "/api/*", "/admin", "/regex/")
        """
        if path not in self.allowed_paths:
            self.allowed_paths.append(path)
            self._compile_patterns()
    
    def add_exclusion(self, path: str) -> None:
        """
        Add excluded path (denylist).
        
        Args:
            path: Path pattern to exclude
        """
        if path not in self.excluded_paths:
            self.excluded_paths.append(path)
            self._compile_patterns()
    
    def _compile_patterns(self) -> None:
        """Compile regex patterns for performance."""
        # Compile domain patterns
        self._domain_patterns = []
        for domain in self.allowed_domains:
            pattern = self._domain_to_regex(domain)
            if pattern:
                self._domain_patterns.append(re.compile(pattern, re.IGNORECASE))
        
        # Compile path patterns
        self._path_patterns = []
        for path in self.allowed_paths:
            pattern = self._path_to_regex(path)
            if pattern:
                self._path_patterns.append(re.compile(pattern))
        
        # Compile exclusion patterns
        self._exclude_patterns = []
        for path in self.excluded_paths:
            pattern = self._path_to_regex(path)
            if pattern:
                self._exclude_patterns.append(re.compile(pattern))
    
    def _domain_to_regex(self, domain: str) -> Optional[str]:
        """
        Convert domain pattern to regex.
        
        Args:
            domain: Domain pattern
            
        Returns:
            Regex pattern or None
        """
        # Regex pattern (starts with / and ends with /)
        if domain.startswith('/') and domain.endswith('/'):
            return domain[1:-1]
        
        # Wildcard pattern
        if '*' in domain:
            # Escape dots, convert * to .*
            pattern = domain.replace('.', r'\.').replace('*', '.*')
            return f"^{pattern}$"
        
        # Exact match
        escaped = re.escape(domain)
        if self.allow_subdomains:
            # Allow subdomains: ^(.*\.)?domain\.com$
            return f"^(.*\\.)?{escaped}$"
        else:
            return f"^{escaped}$"
    
    def _path_to_regex(self, path: str) -> Optional[str]:
        """
        Convert path pattern to regex.
        
        Args:
            path: Path pattern
            
        Returns:
            Regex pattern or None
        """
        # Regex pattern
        if path.startswith('/') and path.endswith('/'):
            return path[1:-1]
        
        # Wildcard pattern
        if '*' in path:
            # Escape special chars, convert * to .*
            pattern = re.escape(path).replace(r'\*', '.*')
            return f"^{pattern}$"
        
        # Exact match or prefix
        if path.endswith('/*'):
            # Prefix match: /api/* -> ^/api/
            escaped = re.escape(path[:-2])
            return f"^{escaped}/.*"
        else:
            # Exact match
            escaped = re.escape(path)
            return f"^{escaped}$"
    
    def validate_url(self, url: str) -> Tuple[bool, str]:
        """
        Validate if URL is in scope.
        
        Args:
            url: URL to validate
            
        Returns:
            (is_allowed, reason) tuple
        """
        try:
            parsed = urlparse(url)
        except Exception as e:
            return False, f"Invalid URL: {e}"
        
        # Check protocol. ws/wss are treated as the upgrade-equivalent of
        # http/https for scope purposes: a WebSocket connection begins as
        # an HTTP request and is scoped to the same domain, so an allowlist
        # written before WebSocket scanning existed (typically just
        # ["http", "https"]) should not silently block every ws(s)://
        # endpoint - domain/path/port checks below still apply identically.
        if self.allowed_protocols:
            scheme = parsed.scheme
            equivalent_scheme = {"wss": "https", "ws": "http"}.get(scheme, scheme)
            if scheme not in self.allowed_protocols and equivalent_scheme not in self.allowed_protocols:
                return False, f"Protocol {parsed.scheme} not allowed"
        
        # Check port
        if self.allowed_ports:
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme in ('https', 'wss') else 80
            if port not in self.allowed_ports:
                return False, f"Port {port} not allowed"
        
        # Check domain
        # Check the host a client will really connect to: netloc also carries
        # userinfo ("allowed.com:x@evil.com"), and HTTP clients end the host at
        # a backslash where urlparse does not.
        if '\\' in parsed.netloc:
            return False, "Backslash in URL host is not allowed"
        domain_allowed, domain_reason = self.validate_domain(parsed.hostname or '')
        if not domain_allowed:
            return False, domain_reason
        
        # Check path exclusions first (denylist takes precedence)
        path_excluded, exclude_reason = self._check_exclusions(parsed.path)
        if path_excluded:
            return False, exclude_reason
        
        # Check path
        path_allowed, path_reason = self.validate_path(parsed.path)
        if not path_allowed:
            return False, path_reason
        
        return True, "URL is in scope"
    
    def validate_domain(self, domain: str) -> Tuple[bool, str]:
        """
        Validate if domain is in scope.
        
        Args:
            domain: Domain to validate
            
        Returns:
            (is_allowed, reason) tuple
        """
        # HackerOne mode: Check if subdomain (subdomains out of scope unless explicit)
        if self.hackerone_mode:
            # Check if this is a subdomain of any allowed domain
            for allowed_domain in self.allowed_domains:
                # Remove wildcards for comparison
                base_domain = allowed_domain.replace('*.', '').replace('*', '')
                if domain.endswith('.' + base_domain) and domain != base_domain:
                    # This is a subdomain, check if explicitly allowed
                    if allowed_domain.startswith('*.') or domain in self.allowed_domains:
                        # Explicitly allowed
                        break
                    else:
                        # Subdomain not explicitly listed = out of scope
                        return False, f"Subdomain {domain} not explicitly listed in scope (HackerOne rule: subdomains out of scope unless explicit)"
        
        # Default behavior when no rules
        if not self.allowed_domains:
            # Only deny if explicitly configured with strict mode
            if self.default_deny and self.config.get("strict_mode", False):
                return False, "No domain rules configured (default deny)"
            else:
                # Default: allow when no rules (for testing without scope config)
                return True, "No domain rules (default allow)"
        
        # Check against patterns
        for pattern in self._domain_patterns:
            if pattern.match(domain):
                return True, f"Domain matches pattern"
        
        return False, f"Domain {domain} not in allowed list"
    
    def validate_path(self, path: str) -> Tuple[bool, str]:
        """
        Validate if path is in scope.
        
        Args:
            path: Path to validate
            
        Returns:
            (is_allowed, reason) tuple
        """
        # If no path rules, allow all (if domain is allowed)
        if not self.allowed_paths:
            return True, "No path rules (allow all)"
        
        # Check against patterns
        for pattern in self._path_patterns:
            if pattern.match(path):
                return True, f"Path matches pattern"
        
        return False, f"Path {path} not in allowed list"
    
    def _check_exclusions(self, path: str) -> Tuple[bool, str]:
        """
        Check if path is excluded (denylist).
        
        Args:
            path: Path to check
            
        Returns:
            (is_excluded, reason) tuple
        """
        if not self.excluded_paths:
            return False, ""
        
        for pattern in self._exclude_patterns:
            if pattern.match(path):
                return True, f"Path {path} is excluded"
        
        return False, ""
    
    def is_allowed(self, url: str) -> bool:
        """
        Check if URL is allowed (simple boolean).
        
        Args:
            url: URL to check
            
        Returns:
            True if allowed, False otherwise
        """
        allowed, _ = self.validate_url(url)
        return allowed
    
    def detect_testnet(self, url: str) -> bool:
        """
        Detect if URL is a testnet environment (e.g., testnet.bitmex.com).
        
        Args:
            url: URL to check
            
        Returns:
            True if testnet detected
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Testnet indicators
            testnet_indicators = ["testnet", "test", "staging", "dev", "sandbox"]
            return any(indicator in domain for indicator in testnet_indicators)
        except Exception:
            return False
    
    def prefer_testnet(self, url: str) -> str:
        """
        Prefer testnet over production (e.g., testnet.bitmex.com over www.bitmex.com).
        
        Args:
            url: Original URL
            
        Returns:
            Modified URL preferring testnet
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # If already testnet, return as-is
            if self.detect_testnet(url):
                return url
            
            # Try to convert to testnet
            if "www." in domain:
                testnet_domain = domain.replace("www.", "testnet.")
            elif "." in domain:
                parts = domain.split(".", 1)
                testnet_domain = f"testnet.{parts[1]}"
            else:
                return url
            
            # Reconstruct URL with testnet domain
            new_url = f"{parsed.scheme}://{testnet_domain}{parsed.path}"
            if parsed.query:
                new_url += f"?{parsed.query}"
            if parsed.fragment:
                new_url += f"#{parsed.fragment}"
            
            self.logger.info(f"Preferring testnet: {url} -> {new_url}")
            return new_url
            
        except Exception:
            return url
    
    def add_rule(self, rule_type: str, pattern: str) -> None:
        """
        Add scope rule dynamically.
        
        Args:
            rule_type: Rule type ("domain", "path", "exclude")
            pattern: Pattern to add
        """
        if rule_type == "domain":
            self.add_domain(pattern)
        elif rule_type == "path":
            self.add_path(pattern)
        elif rule_type == "exclude":
            self.add_exclusion(pattern)
        else:
            raise ValueError(f"Unknown rule type: {rule_type}")
    
    def get_rules(self) -> Dict[str, Any]:
        """
        Get current scope rules.
        
        Returns:
            Dictionary of scope rules
        """
        return {
            "domains": self.allowed_domains.copy(),
            "paths": self.allowed_paths.copy(),
            "exclude": self.excluded_paths.copy(),
            "ports": self.allowed_ports.copy(),
            "protocols": self.allowed_protocols.copy(),
            "default_deny": self.default_deny,
            "allow_subdomains": self.allow_subdomains
        }

