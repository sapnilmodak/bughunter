"""
Helpers - Common utility functions

Provides URL manipulation, encoding/decoding, validation utilities,
and other common helper functions.
"""

from typing import Optional, Dict, Any
from urllib.parse import urlparse, urljoin, urlunparse, parse_qs, urlencode
import hashlib
import base64


class Helpers:
    """Common helper functions for SIORF."""
    
    @staticmethod
    def normalize_url(url: str) -> str:
        """
        Normalize URL for comparison.
        
        Args:
            url: URL string
            
        Returns:
            Normalized URL
        """
        parsed = urlparse(url)
        
        # Normalize scheme and netloc to lowercase
        normalized = parsed._replace(
            scheme=parsed.scheme.lower(),
            netloc=parsed.netloc.lower()
        )
        
        return urlunparse(normalized)
    
    @staticmethod
    def join_url(base: str, path: str) -> str:
        """
        Join base URL with path.
        
        Args:
            base: Base URL
            path: Path to join
            
        Returns:
            Joined URL
        """
        return urljoin(base, path)
    
    @staticmethod
    def parse_query_string(query_string: str) -> Dict[str, list]:
        """
        Parse query string into dictionary.
        
        Args:
            query_string: Query string
            
        Returns:
            Dictionary of parameters
        """
        return parse_qs(query_string)
    
    @staticmethod
    def build_query_string(params: Dict[str, Any]) -> str:
        """
        Build query string from dictionary.
        
        Args:
            params: Parameter dictionary
            
        Returns:
            Query string
        """
        # Convert values to strings
        str_params = {k: str(v) for k, v in params.items()}
        return urlencode(str_params)
    
    @staticmethod
    def url_encode(data: str) -> str:
        """
        URL encode string.
        
        Args:
            data: String to encode
            
        Returns:
            URL encoded string
        """
        from urllib.parse import quote
        return quote(data, safe='')
    
    @staticmethod
    def url_decode(data: str) -> str:
        """
        URL decode string.
        
        Args:
            data: URL encoded string
            
        Returns:
            Decoded string
        """
        from urllib.parse import unquote
        return unquote(data)
    
    @staticmethod
    def base64_encode(data: str) -> str:
        """
        Base64 encode string.
        
        Args:
            data: String to encode
            
        Returns:
            Base64 encoded string
        """
        return base64.b64encode(data.encode()).decode()
    
    @staticmethod
    def base64_decode(data: str) -> str:
        """
        Base64 decode string.
        
        Args:
            data: Base64 encoded string
            
        Returns:
            Decoded string
        """
        try:
            return base64.b64decode(data).decode()
        except Exception:
            return ""
    
    @staticmethod
    def hash_string(data: str, algorithm: str = "sha256") -> str:
        """
        Hash string using specified algorithm.
        
        Args:
            data: String to hash
            algorithm: Hash algorithm (md5, sha1, sha256, sha512)
            
        Returns:
            Hexadecimal hash string
        """
        hash_obj = hashlib.new(algorithm)
        hash_obj.update(data.encode())
        return hash_obj.hexdigest()
    
    @staticmethod
    def is_valid_url(url: str) -> bool:
        """
        Validate URL format.
        
        Args:
            url: URL string
            
        Returns:
            True if valid URL
        """
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc])
        except Exception:
            return False
    
    @staticmethod
    def extract_domain(url: str) -> Optional[str]:
        """
        Extract domain from URL.
        
        Args:
            url: URL string
            
        Returns:
            Domain or None
        """
        try:
            parsed = urlparse(url)
            return parsed.netloc
        except Exception:
            return None
    
    @staticmethod
    def sanitize_filename(filename: str) -> str:
        """
        Sanitize filename for filesystem.
        
        Args:
            filename: Filename string
            
        Returns:
            Sanitized filename
        """
        import re
        # Remove invalid characters
        sanitized = re.sub(r'[<>:"/\\|?*]', '_', filename)
        # Limit length
        if len(sanitized) > 255:
            sanitized = sanitized[:255]
        return sanitized

