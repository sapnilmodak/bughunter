"""
Test Detection - File Upload Detector
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.detection.file_upload_detector import FileUploadDetector


async def test_file_upload_detector():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - File Upload Detector")
    logger.info("=" * 60)
    detector = FileUploadDetector()
    result = detector.detect("File uploaded successfully to uploads/abc.txt")
    assert result["is_upload"] is True
    logger.info("OK File upload detector works")
    return True


if __name__ == "__main__":
    result = asyncio.run(test_file_upload_detector())
    sys.exit(0 if result else 1)

