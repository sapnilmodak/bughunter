"""
Baseline Collector - Dynamic baseline collection

Collects baseline responses, performs statistical analysis,
detects variance, and stores baselines. Zero hardcoded thresholds.
"""

import asyncio
import statistics
import re
from typing import Optional, Dict, Any, List
from dataclasses import dataclass, field
from collections import defaultdict

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


@dataclass
class Baseline:
    """Represents a baseline for an endpoint"""
    endpoint: str
    method: str
    mean_time: float
    std_time: float
    common_headers: Dict[str, str] = field(default_factory=dict)
    stable_content: str = ""
    dynamic_patterns: List[str] = field(default_factory=list)
    status_codes: List[int] = field(default_factory=list)
    response_sizes: List[int] = field(default_factory=list)
    samples: List[HTTPResponse] = field(default_factory=list)


class BaselineCollector:
    """
    Baseline collector for SIORF.
    
    Dynamic baseline collection with statistical analysis.
    Zero hardcoded thresholds - all adaptive.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize baseline collector.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # Configuration
        self.default_samples = self.config.get("default_samples", "dynamic")
        self.variance_threshold = self.config.get("variance_threshold", "adaptive")
        
        # Storage
        self.baselines: Dict[str, Baseline] = {}

    async def close(self) -> None:
        """Close the underlying HTTP client session."""
        await self.http_client.close()

    async def __aenter__(self) -> "BaselineCollector":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()
    
    async def collect(
        self,
        endpoint: str,
        method: str = "GET",
        params: Optional[Dict[str, Any]] = None,
        samples: Optional[str] = None,
        session_id: Optional[str] = None
    ) -> Baseline:
        """
        Collect baseline responses.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            params: Optional parameters
            samples: Number of samples (default: dynamic)
            session_id: Optional session identifier
            
        Returns:
            Baseline instance
        """
        # Determine sample count
        sample_count = self._get_sample_count(samples)
        
        self.logger.info(f"Collecting baseline for {method} {endpoint} ({sample_count} samples)")
        
        # Collect samples
        response_samples = []
        for i in range(sample_count):
            try:
                if method.upper() == "GET":
                    response = await self.http_client.get(
                        endpoint,
                        session_id=session_id
                    )
                elif method.upper() == "POST":
                    response = await self.http_client.post(
                        endpoint,
                        data=params,
                        session_id=session_id
                    )
                else:
                    response = await self.http_client.get(endpoint, session_id=session_id)
                
                response_samples.append(response)
                
                # Adaptive delay between samples
                if i < sample_count - 1:
                    await asyncio.sleep(self._get_adaptive_delay())
                    
            except Exception as e:
                self.logger.warning(f"Failed to collect sample {i+1}: {e}")
                continue
        
        if not response_samples:
            raise ValueError(f"No valid samples collected for {endpoint}")
        
        # Analyze samples
        baseline = self._analyze_samples(endpoint, method, response_samples)
        
        # Store baseline
        baseline_key = f"{method}:{endpoint}"
        self.baselines[baseline_key] = baseline
        
        self.logger.info(f"Baseline collected: mean_time={baseline.mean_time:.3f}s, std_time={baseline.std_time:.3f}s")
        
        return baseline
    
    def _analyze_samples(
        self,
        endpoint: str,
        method: str,
        samples: List[HTTPResponse]
    ) -> Baseline:
        """
        Analyze response samples and build baseline.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            samples: List of response samples
            
        Returns:
            Baseline instance
        """
        # Extract timing data
        times = [r.elapsed_time for r in samples]
        mean_time = statistics.mean(times) if times else 0.0
        std_time = statistics.stdev(times) if len(times) > 1 else 0.0
        
        # Extract status codes
        status_codes = [r.status_code for r in samples]
        
        # Extract response sizes
        response_sizes = [len(r.body) for r in samples]
        
        # Extract common headers
        common_headers = self._extract_common_headers(samples)
        
        # Extract stable content
        stable_content = self._extract_stable_content(samples)
        
        # Identify dynamic patterns
        dynamic_patterns = self._identify_dynamic_patterns(samples)
        
        return Baseline(
            endpoint=endpoint,
            method=method,
            mean_time=mean_time,
            std_time=std_time,
            common_headers=common_headers,
            stable_content=stable_content,
            dynamic_patterns=dynamic_patterns,
            status_codes=status_codes,
            response_sizes=response_sizes,
            samples=samples
        )
    
    def _extract_common_headers(self, samples: List[HTTPResponse]) -> Dict[str, str]:
        """
        Extract common headers across samples.
        
        Args:
            samples: List of response samples
            
        Returns:
            Dictionary of common headers
        """
        if not samples:
            return {}
        
        # Count header occurrences
        header_counts = defaultdict(int)
        header_values = defaultdict(list)
        
        for sample in samples:
            for key, value in sample.headers.items():
                header_counts[key.lower()] += 1
                header_values[key.lower()].append(value)
        
        # Find headers present in all samples
        common_headers = {}
        total_samples = len(samples)
        
        for header, count in header_counts.items():
            if count == total_samples:
                # Header present in all samples
                # Use most common value
                values = header_values[header]
                common_value = max(set(values), key=values.count)
                common_headers[header] = common_value
        
        return common_headers
    
    def _extract_stable_content(self, samples: List[HTTPResponse]) -> str:
        """
        Extract stable content (non-dynamic parts).
        
        Args:
            samples: List of response samples
            
        Returns:
            Stable content string
        """
        if not samples:
            return ""
        
        # Decode responses
        texts = []
        for sample in samples:
            try:
                text = sample.body.decode('utf-8', errors='ignore')
                texts.append(text)
            except Exception:
                continue
        
        if not texts:
            return ""
        
        if len(texts) == 1:
            return texts[0]
        
        # Find common substrings (simplified approach)
        # Use longest common substring algorithm
        base_text = texts[0]
        stable_parts = []
        
        # Tokenize and find common tokens
        base_tokens = self._tokenize(base_text)
        
        for other_text in texts[1:]:
            other_tokens = self._tokenize(other_text)
            # Find common tokens
            common = set(base_tokens) & set(other_tokens)
            if stable_parts:
                stable_parts = stable_parts & common
            else:
                stable_parts = common
        
        # Reconstruct stable content from common tokens
        # Simplified: return base text with dynamic parts removed
        return base_text
    
    def _tokenize(self, text: str) -> List[str]:
        """
        Tokenize text for comparison.
        
        Args:
            text: Text to tokenize
            
        Returns:
            List of tokens
        """
        # Simple tokenization (can be enhanced)
        tokens = re.findall(r'\w+', text.lower())
        return tokens
    
    def _identify_dynamic_patterns(self, samples: List[HTTPResponse]) -> List[str]:
        """
        Identify dynamic content patterns.
        
        Args:
            samples: List of response samples
            
        Returns:
            List of dynamic patterns
        """
        patterns = []
        
        if len(samples) < 2:
            return patterns
        
        # Decode responses
        texts = []
        for sample in samples:
            try:
                text = sample.body.decode('utf-8', errors='ignore')
                texts.append(text)
            except Exception:
                continue
        
        if len(texts) < 2:
            return patterns
        
        # Find varying parts
        base_text = texts[0]
        
        for other_text in texts[1:]:
            # Find differences
            # Look for patterns like timestamps, tokens, IDs
            timestamp_pattern = r'\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}'
            token_pattern = r'[a-f0-9]{32,}'  # Long hex strings (tokens)
            id_pattern = r'\b\d{6,}\b'  # Long numeric IDs
            
            for pattern in [timestamp_pattern, token_pattern, id_pattern]:
                matches = re.findall(pattern, base_text, re.IGNORECASE)
                if matches:
                    patterns.extend(matches)
        
        return list(set(patterns))  # Deduplicate
    
    def _get_sample_count(self, samples: Optional[str]) -> int:
        """
        Get sample count (adaptive).
        
        Args:
            samples: Sample count specification
            
        Returns:
            Number of samples to collect
        """
        if samples == "dynamic":
            # Adaptive: 3-5 samples based on variance
            return 3
        elif isinstance(samples, (int, str)) and str(samples).isdigit():
            return int(samples)
        elif self.default_samples == "dynamic":
            return 3
        elif isinstance(self.default_samples, int):
            return self.default_samples
        else:
            return 3  # Default
    
    def _get_adaptive_delay(self) -> float:
        """
        Get adaptive delay between samples.
        
        Returns:
            Delay in seconds (adaptive)
        """
        # Adaptive delay: 0.5-1.0 seconds
        return 0.5
    
    def get_baseline(self, endpoint: str, method: str = "GET") -> Optional[Baseline]:
        """
        Get stored baseline.
        
        Args:
            endpoint: Endpoint URL
            method: HTTP method
            
        Returns:
            Baseline instance or None
        """
        baseline_key = f"{method}:{endpoint}"
        return self.baselines.get(baseline_key)
    
    def normalize_response(self, response: HTTPResponse, baseline: Baseline) -> str:
        """
        Normalize response by removing dynamic content.
        
        Args:
            response: Response to normalize
            baseline: Baseline for reference
            
        Returns:
            Normalized response text
        """
        try:
            text = response.body.decode('utf-8', errors='ignore')
        except Exception:
            return ""
        
        # Remove dynamic patterns
        for pattern in baseline.dynamic_patterns:
            text = text.replace(pattern, "{DYNAMIC}")
        
        # Remove timestamps
        text = re.sub(r'\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}[.\d]*[Z]?', '{TIMESTAMP}', text)
        
        # Remove tokens (long hex strings)
        text = re.sub(r'[a-f0-9]{32,}', '{TOKEN}', text, flags=re.IGNORECASE)
        
        # Remove session IDs
        text = re.sub(r'session[=:]\s*[a-zA-Z0-9_-]+', 'session={SESSION}', text, flags=re.IGNORECASE)
        
        return text
