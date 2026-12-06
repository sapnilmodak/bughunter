"""
Test API - Server
Tests API server initialization
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_api_server():
    """Test API Server feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: API - Server")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.api.server import create_app
        logger.info("✓ Import successful")
        
        # Test app creation
        app = create_app()
        logger.info("✓ App created successfully")
        
        # Verify app
        assert app is not None, "App should not be None"
        assert hasattr(app, 'routes'), "App missing routes"
        logger.info("✓ App structure valid")
        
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
    result = asyncio.run(test_api_server())
    sys.exit(0 if result else 1)



