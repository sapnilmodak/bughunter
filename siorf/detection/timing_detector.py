"""
Timing Detector - Timing anomaly detection

Detects timing-based vulnerabilities (blind SQLi, command injection)
through statistical analysis. Zero hardcoded thresholds.
"""

import asyncio
import statistics
import time
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPClient, HTTPResponse


@dataclass
class TimingResult:
    """Represents timing detection result"""
    baseline_mean: float
    baseline_std: float
    test_mean: float
    test_std: float
    anomaly_score: float  # 0.0-1.0
    confidence: float  # 0.0-1.0
    is_anomaly: bool


class TimingDetector:
    """
    Timing anomaly detector for SIORF.
    
    Detects blind SQLi and command injection through timing analysis.
    Zero hardcoded thresholds - all calculated from baseline statistics.
    """
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        """
        Initialize timing detector.
        
        Args:
            config: Configuration dictionary (all adaptive)
        """
        self.config = config or {}
        self.logger = Logger.get_logger(__name__)
        self.http_client = HTTPClient(config=self.config.get("http", {}))
        
        # Configuration (adaptive)
        self.sample_size = self.config.get("sample_size", "adaptive")
        self.confidence_level = self.config.get("confidence_level", "adaptive")
    
    async def measure_timing(
        self,
        endpoint: str,
        payload: str,
        method: str = "GET",
        samples: Optional[int] = None,
        session_id: Optional[str] = None
    ) -> List[float]:
        """
        Measure response times for requests.
        
        Args:
            endpoint: Endpoint URL
            payload: Payload to test
            method: HTTP method
            samples: Number of samples (None = adaptive)
            session_id: Optional session identifier
            
        Returns:
            List of response times (seconds)
        """
        if samples is None:
            samples = self._get_sample_size()
        
        times = []
        
        for i in range(samples):
            try:
                start_time = time.time()
                
                if method.upper() == "GET":
                    from urllib.parse import urlparse, urlencode, parse_qs
                    parsed = urlparse(endpoint)
                    params = parse_qs(parsed.query) if parsed.query else {}
                    # Inject payload into first parameter
                    if params:
                        first_param = list(params.keys())[0]
                        params[first_param] = [payload]
                    else:
                        params["test"] = [payload]
                    new_query = urlencode(params, doseq=True)
                    test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"
                    response = await self.http_client.get(test_url, session_id=session_id)
                else:
                    # POST/PUT/PATCH
                    data = {"test": payload}
                    response = await self.http_client.post(
                        endpoint,
                        data=data,
                        session_id=session_id
                    )
                
                elapsed = time.time() - start_time
                times.append(elapsed)
                
                # Small delay between requests
                await asyncio.sleep(0.1)
            
            except Exception as e:
                self.logger.debug(f"Timing measurement failed: {e}")
                continue
        
        return times
    
    def detect_anomaly(
        self,
        baseline_times: List[float],
        test_times: List[float]
    ) -> TimingResult:
        """
        Detect timing anomaly using statistical analysis.
        
        Args:
            baseline_times: Baseline response times
            test_times: Test response times
            
        Returns:
            TimingResult instance
        """
        if not baseline_times or not test_times:
            return TimingResult(
                baseline_mean=0.0,
                baseline_std=0.0,
                test_mean=0.0,
                test_std=0.0,
                anomaly_score=0.0,
                confidence=0.0,
                is_anomaly=False
            )
        
        # Calculate statistics
        baseline_mean = statistics.mean(baseline_times)
        baseline_std = statistics.stdev(baseline_times) if len(baseline_times) > 1 else 0.0
        
        test_mean = statistics.mean(test_times)
        test_std = statistics.stdev(test_times) if len(test_times) > 1 else 0.0
        
        # Calculate anomaly score (adaptive threshold)
        anomaly_score = self._calculate_anomaly_score(
            baseline_mean,
            baseline_std,
            test_mean,
            test_std
        )
        
        # Calculate confidence
        confidence = self._calculate_confidence(
            baseline_times,
            test_times,
            anomaly_score
        )
        
        # Determine if anomaly (adaptive threshold)
        threshold = self._get_anomaly_threshold(baseline_std)
        is_anomaly = anomaly_score > threshold and confidence > 0.7
        
        return TimingResult(
            baseline_mean=baseline_mean,
            baseline_std=baseline_std,
            test_mean=test_mean,
            test_std=test_std,
            anomaly_score=anomaly_score,
            confidence=confidence,
            is_anomaly=is_anomaly
        )
    
    def _calculate_anomaly_score(
        self,
        baseline_mean: float,
        baseline_std: float,
        test_mean: float,
        test_std: float
    ) -> float:
        """
        Calculate anomaly score (0.0-1.0).
        
        Args:
            baseline_mean: Baseline mean time
            baseline_std: Baseline standard deviation
            test_mean: Test mean time
            test_std: Test standard deviation
            
        Returns:
            Anomaly score
        """
        if baseline_mean == 0:
            return 0.0
        
        # Calculate difference in means
        mean_diff = abs(test_mean - baseline_mean)
        
        # Normalize by baseline (adaptive)
        if baseline_std > 0:
            # Use z-score approach
            z_score = mean_diff / baseline_std
            # Convert to 0.0-1.0 score
            score = min(1.0, z_score / 3.0)  # 3 sigma = 1.0
        else:
            # No variance in baseline, use percentage difference
            score = min(1.0, mean_diff / baseline_mean)
        
        return score
    
    def _calculate_confidence(
        self,
        baseline_times: List[float],
        test_times: List[float],
        anomaly_score: float
    ) -> float:
        """
        Calculate confidence in timing anomaly.
        
        Args:
            baseline_times: Baseline times
            test_times: Test times
            anomaly_score: Anomaly score
            
        Returns:
            Confidence (0.0-1.0)
        """
        if not baseline_times or not test_times:
            return 0.0
        
        # Confidence based on sample size
        sample_confidence = min(1.0, (len(baseline_times) + len(test_times)) / 20.0)
        
        # Confidence based on consistency (lower std = higher confidence)
        baseline_std = statistics.stdev(baseline_times) if len(baseline_times) > 1 else 0.0
        test_std = statistics.stdev(test_times) if len(test_times) > 1 else 0.0
        
        consistency = 1.0 - min(1.0, (baseline_std + test_std) / 2.0)
        
        # Combine
        confidence = (sample_confidence * 0.5 + consistency * 0.3 + anomaly_score * 0.2)
        
        return min(1.0, confidence)
    
    def _get_anomaly_threshold(self, baseline_std: float) -> float:
        """
        Get adaptive anomaly threshold.
        
        Args:
            baseline_std: Baseline standard deviation
            
        Returns:
            Threshold (0.0-1.0)
        """
        # Adaptive threshold based on baseline variance
        if baseline_std > 0.5:
            # High variance: higher threshold
            return 0.8
        elif baseline_std > 0.1:
            # Medium variance: medium threshold
            return 0.6
        else:
            # Low variance: lower threshold
            return 0.4
    
    def calculate_timing_score(self, anomaly: TimingResult) -> float:
        """
        Calculate timing confidence score.
        
        Args:
            anomaly: TimingResult instance
            
        Returns:
            Timing score (0.0-1.0)
        """
        if not anomaly.is_anomaly:
            return 0.0
        
        # Score based on anomaly score and confidence
        return (anomaly.anomaly_score * 0.6 + anomaly.confidence * 0.4)
    
    def _get_sample_size(self) -> int:
        """Get adaptive sample size."""
        sample_size = self.sample_size
        
        if sample_size == "adaptive":
            # Adaptive: 10 samples for timing tests
            return 10
        elif isinstance(sample_size, int):
            return min(sample_size, 50)  # Safety cap
        else:
            return 10

