"""
Test Controller - Orchestrator
Tests orchestrator initialization
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_orchestrator():
    """Test Orchestrator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Controller - Orchestrator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.controller.orchestrator import Orchestrator
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        orchestrator = Orchestrator(config=config.config)
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(orchestrator, 'create_scan_job'), "create_scan_job method missing"
        assert hasattr(orchestrator, 'start_scan'), "start_scan method missing"
        assert hasattr(orchestrator, 'worker_pool'), "worker_pool missing"
        logger.info("✓ All required attributes present")
        
        await orchestrator.shutdown()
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
    result = asyncio.run(test_orchestrator())
    sys.exit(0 if result else 1)



