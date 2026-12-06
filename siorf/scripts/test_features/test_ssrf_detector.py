"""
Test Detection - SSRF Detector
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.detection.ssrf_detector import SSRFDetector


async def test_ssrf_detector():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - SSRF Detector")
    logger.info("=" * 60)
    detector = SSRFDetector()
    result = detector.detect("Fetched from 169.254.169.254 metadata")
    assert result["is_ssrf"] is True
    logger.info("OK SSRF detector works")
    return True


if __name__ == "__main__":
    result = asyncio.run(test_ssrf_detector())
    sys.exit(0 if result else 1)

