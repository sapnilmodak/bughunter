"""
Test Detection - Access Control Detector
Validates IDOR/ACL detection logic.
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.utils.http_client import HTTPResponse
from siorf.detection.access_control_detector import AccessControlDetector


async def test_access_control_detector():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Access Control Detector")
    logger.info("=" * 60)

    try:
        detector = AccessControlDetector()

        low = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"User data: alice",
            url="https://example.com/user/1",
            elapsed_time=0.1
        )
        high = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"User data: alice",
            url="https://example.com/user/1",
            elapsed_time=0.1
        )

        result = detector.compare(low, high)
        assert result.is_issue is True
        logger.info("OK Access control detector flags similar responses")
        return True
    except Exception as e:
        logger.error(f"FAIL Access control detector test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_access_control_detector())
    sys.exit(0 if result else 1)

