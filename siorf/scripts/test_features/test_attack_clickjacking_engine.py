"""
Test Attack Engine - Clickjacking Engine
Tests clickjacking engine functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_clickjacking_engine():
    """Test Clickjacking Engine feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Clickjacking Engine")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.clickjacking_engine import ClickjackingEngine
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        engine = ClickjackingEngine(config=config.config.get("attack_engine", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(engine, 'test'), "test method missing"
        assert hasattr(engine, 'http_client'), "http_client missing"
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
    result = asyncio.run(test_clickjacking_engine())
    sys.exit(0 if result else 1)



