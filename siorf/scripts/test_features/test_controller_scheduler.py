"""
Test Controller - Scheduler
Tests scheduler
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_scheduler():
    """Test Scheduler feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Controller - Scheduler")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.controller.scheduler import Scheduler
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        scheduler = Scheduler(config=config.config.get("scheduler", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(scheduler, 'schedule'), "schedule method missing"
        assert hasattr(scheduler, 'task_queue'), "task_queue missing"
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
    result = asyncio.run(test_scheduler())
    sys.exit(0 if result else 1)



