"""
Test Core - Noise Suppression
Tests noise suppression
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_noise_suppression():
    """Test Noise Suppression feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Core - Noise Suppression")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.core.noise_suppression_engine import NoiseSuppressionEngine
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        engine = NoiseSuppressionEngine(config=config.config.get("noise_suppression", {}))
        logger.info("✓ Initialization successful")
        
        # Test should_suppress method
        finding = {"vulnerability": "clickjacking", "severity": "low"}
        should_suppress, reason = engine.should_suppress(finding)
        logger.info(f"✓ Suppression check: {should_suppress}, reason: {reason}")
        
        # Verify result
        assert isinstance(should_suppress, bool), "should_suppress should return bool"
        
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
    result = asyncio.run(test_noise_suppression())
    sys.exit(0 if result else 1)



