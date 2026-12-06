"""
Test Controller - Session Manager
Tests session management
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_session_manager():
    """Test Session Manager feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Controller - Session Manager")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.controller.session_manager import SessionManager, Session
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        manager = SessionManager(config=config.config.get("session", {}))
        logger.info("✓ Initialization successful")
        
        # Test create_session
        session = manager.create_session("https://example.com")
        logger.info(f"✓ Session created: {session.session_id}")
        
        # Verify session
        assert hasattr(session, 'session_id'), "Session missing session_id"
        assert hasattr(session, 'cookies'), "Session missing cookies"
        logger.info("✓ Session structure valid")
        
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
    result = asyncio.run(test_session_manager())
    sys.exit(0 if result else 1)



