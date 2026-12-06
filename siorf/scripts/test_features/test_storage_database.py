"""
Test Storage - Database
Tests database operations
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_database():
    """Test Database feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Storage - Database")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.storage.database import Database
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        db = Database(db_path=":memory:")  # Use in-memory database for testing
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(db, 'connect'), "connect method missing"
        assert hasattr(db, 'execute'), "execute method missing"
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
    result = asyncio.run(test_database())
    sys.exit(0 if result else 1)



