"""
Test Integrations - HackerOne
Tests HackerOne integration
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_hackerone():
    """Test HackerOne Integration feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Integrations - HackerOne")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.integrations.hackerone import HackerOneIntegration
        logger.info("✓ Import successful")
        
        # Test initialization
        integration = HackerOneIntegration("test_user", config={})
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(integration, 'add_headers'), "add_headers method missing"
        assert hasattr(integration, 'email_alias'), "email_alias missing"
        logger.info("✓ All required attributes present")
        
        # Test add_headers
        headers = integration.add_headers()
        logger.info(f"✓ Headers added: {list(headers.keys())}")
        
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
    result = asyncio.run(test_hackerone())
    sys.exit(0 if result else 1)



