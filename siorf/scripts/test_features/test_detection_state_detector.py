"""
Test Detection - State Detector
Tests state detection
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_state_detector():
    """Test State Detector feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - State Detector")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.state_detector import StateDetector
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        detector = StateDetector(config=config.config.get("detection", {}))
        logger.info("OK Initialization successful")
        
        # Test basic attributes
        assert hasattr(detector, 'extract_state'), "extract_state method missing"
        assert hasattr(detector, 'detect_state_change'), "detect_state_change method missing"
        logger.info("OK All required attributes present")
        
        logger.info("OK All tests passed")
        return True
        
    except ImportError as e:
        logger.error(f"FAIL Import failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    except Exception as e:
        logger.error(f"FAIL Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_state_detector())
    sys.exit(0 if result else 1)


