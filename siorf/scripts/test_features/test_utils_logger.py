"""
Test Utils - Logger
Tests logging
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger


async def test_logger():
    """Test Logger feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Utils - Logger")
    logger.info("=" * 60)
    
    try:
        # Test import (already imported at module scope)
        logger.info("OK Import successful")
        
        # Test get_logger
        test_logger = Logger.get_logger("test_module")
        logger.info("OK Logger instance created")
        
        # Test logging methods
        test_logger.debug("Debug message")
        test_logger.info("Info message")
        test_logger.warning("Warning message")
        test_logger.error("Error message")
        logger.info("OK All log levels working")
        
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
    result = asyncio.run(test_logger())
    sys.exit(0 if result else 1)


