"""
Test Discovery - Auth Handler
Tests authentication handling functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_auth_handler():
    """Test Auth Handler feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Discovery - Auth Handler")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.discovery.auth_handler import AuthHandler, AuthFlow
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        handler = AuthHandler(config=config.config.get("discovery", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(handler, 'discover_auth_flow'), "discover_auth_flow method missing"
        assert hasattr(handler, 'http_client'), "http_client missing"
        logger.info("✓ All required attributes present")
        
        # Test method is callable (don't actually call to avoid network dependency)
        assert callable(handler.discover_auth_flow), "discover_auth_flow is not callable"
        logger.info("✓ discover_auth_flow method is callable")
        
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
    result = asyncio.run(test_auth_handler())
    sys.exit(0 if result else 1)



