"""
Test Controller - Rate Limiter
Tests rate limiting
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_rate_limiter():
    """Test Rate Limiter feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Controller - Rate Limiter")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.controller.rate_limiter import RateLimiter
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        limiter = RateLimiter(config=config.config.get("rate_limiter", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(limiter, 'acquire'), "acquire method missing"
        assert hasattr(limiter, 'domain_limits'), "domain_limits missing"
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
    result = asyncio.run(test_rate_limiter())
    sys.exit(0 if result else 1)



