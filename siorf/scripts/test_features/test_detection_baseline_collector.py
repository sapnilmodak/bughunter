"""
Test Detection - Baseline Collector
Tests baseline collection functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_baseline_collector():
    """Test Baseline Collector feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Baseline Collector")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.baseline_collector import BaselineCollector, Baseline
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        collector = BaselineCollector(config=config.config.get("detection", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(collector, 'collect'), "collect method missing"
        assert hasattr(collector, 'http_client'), "http_client missing"
        logger.info("✓ All required attributes present")
        
        logger.info("✓ All tests passed")
        return True
        
    except ImportError as e:
        logger.error(f"✗ Import failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    except Exception as e:
        logger.error(f"✗ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_baseline_collector())
    sys.exit(0 if result else 1)



