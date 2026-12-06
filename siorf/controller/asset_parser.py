"""
Asset Parser - Asset list parser

Parses asset lists (subdomains, IPs, URLs) from various formats.
Zero hardcoded parsing - all adaptive.
"""

import json
import yaml
import re
import csv
from typing import Optional, Dict, Any, List
from urllib.parse import urlparse

from siorf.utils.logger import Logger


class AssetParser:
    """
    Asset parser for SIORF.
    
    Parses asset lists from various formats.
    Zero hardcoded parsing - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize asset parser.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
    
    def parse_assets(self, file_path: str) -> Dict[str, List[str]]:
        """
        Parse asset file.
        
        Args:
            file_path: Path to asset file
            
        Returns:
            Dictionary with domains, IPs, URLs lists
        """
        assets = {
            "domains": [],
            "ips": [],
            "urls": []
        }
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
            
            # Detect format and parse
            if file_path.endswith(('.json', '.JSON')):
                data = json.loads(content)
                assets = self._parse_json_assets(data)
            
            elif file_path.endswith(('.yaml', '.yml', '.YAML', '.YML')):
                data = yaml.safe_load(content)
                assets = self._parse_yaml_assets(data)
            
            elif file_path.endswith(('.csv', '.CSV')):
                assets = self._parse_csv_assets(file_path)
            
            else:
                # Plain text
                assets = self._parse_text_assets(content)
        
        except Exception as e:
            self.logger.error(f"Failed to parse asset file {file_path}: {e}")
        
        # Normalize and deduplicate
        assets = self._normalize_assets(assets)
        
        return assets
    
    def extract_domains(self, text: str) -> List[str]:
        """
        Extract domains from text.
        
        Args:
            text: Text to extract from
            
        Returns:
            List of domains
        """
        # Domain regex pattern
        pattern = r'(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}'
        domains = re.findall(pattern, text)
        
        # Filter valid domains
        valid_domains = []
        for domain in domains:
            if self.validate_domain(domain):
                valid_domains.append(domain.lower())
        
        return list(set(valid_domains))  # Deduplicate
    
    def extract_ips(self, text: str) -> List[str]:
        """
        Extract IP addresses from text.
        
        Args:
            text: Text to extract from
            
        Returns:
            List of IP addresses
        """
        # IPv4 pattern
        ipv4_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        ips = re.findall(ipv4_pattern, text)
        
        # Validate IPs
        valid_ips = []
        for ip in ips:
            if self.validate_ip(ip):
                valid_ips.append(ip)
        
        return list(set(valid_ips))  # Deduplicate
    
    def normalize_asset(self, asset: str) -> str:
        """
        Normalize asset string.
        
        Args:
            asset: Asset string
            
        Returns:
            Normalized asset string
        """
        asset = asset.strip()
        
        # Remove protocol if present
        if asset.startswith(("http://", "https://")):
            parsed = urlparse(asset)
            asset = parsed.netloc or parsed.path
        
        # Lowercase
        asset = asset.lower()
        
        return asset
    
    def validate_asset(self, asset: str) -> bool:
        """
        Validate asset.
        
        Args:
            asset: Asset string
            
        Returns:
            True if valid
        """
        # Check if domain or IP
        return self.validate_domain(asset) or self.validate_ip(asset)
    
    def validate_domain(self, domain: str) -> bool:
        """
        Validate domain name.
        
        Args:
            domain: Domain string
            
        Returns:
            True if valid domain
        """
        # Basic domain validation
        if not domain or len(domain) > 253:
            return False
        
        # Check for valid characters
        if not re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$', domain):
            return False
        
        return True
    
    def validate_ip(self, ip: str) -> bool:
        """
        Validate IP address.
        
        Args:
            ip: IP address string
            
        Returns:
            True if valid IP
        """
        parts = ip.split('.')
        if len(parts) != 4:
            return False
        
        try:
            for part in parts:
                num = int(part)
                if num < 0 or num > 255:
                    return False
        except ValueError:
            return False
        
        return True
    
    def _parse_json_assets(self, data: Any) -> Dict[str, List[str]]:
        """Parse JSON assets."""
        assets = {"domains": [], "ips": [], "urls": []}
        
        if isinstance(data, list):
            for item in data:
                if isinstance(item, str):
                    text = item
                    assets["domains"].extend(self.extract_domains(text))
                    assets["ips"].extend(self.extract_ips(text))
                    if text.startswith(("http://", "https://")):
                        assets["urls"].append(text)
        
        elif isinstance(data, dict):
            # Extract from dictionary values
            for value in data.values():
                if isinstance(value, str):
                    text = value
                    assets["domains"].extend(self.extract_domains(text))
                    assets["ips"].extend(self.extract_ips(text))
        
        return assets
    
    def _parse_yaml_assets(self, data: Any) -> Dict[str, List[str]]:
        """Parse YAML assets."""
        return self._parse_json_assets(data)  # Same logic
    
    def _parse_csv_assets(self, file_path: str) -> Dict[str, List[str]]:
        """Parse CSV assets."""
        assets = {"domains": [], "ips": [], "urls": []}
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                reader = csv.reader(f)
                for row in reader:
                    for cell in row:
                        if cell:
                            assets["domains"].extend(self.extract_domains(cell))
                            assets["ips"].extend(self.extract_ips(cell))
        except Exception as e:
            self.logger.debug(f"CSV parsing error: {e}")
        
        return assets
    
    def _parse_text_assets(self, content: str) -> Dict[str, List[str]]:
        """Parse text assets."""
        assets = {"domains": [], "ips": [], "urls": []}
        
        # Extract domains and IPs
        assets["domains"] = self.extract_domains(content)
        assets["ips"] = self.extract_ips(content)
        
        # Extract URLs
        url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
        urls = re.findall(url_pattern, content)
        assets["urls"] = list(set(urls))
        
        return assets
    
    def _normalize_assets(self, assets: Dict[str, List[str]]) -> Dict[str, List[str]]:
        """Normalize and deduplicate assets."""
        normalized = {
            "domains": list(set(self.normalize_asset(d) for d in assets["domains"])),
            "ips": list(set(assets["ips"])),
            "urls": list(set(assets["urls"]))
        }
        
        return normalized

