"""
Test Core - Scope Enforcement
Tests scope enforcement
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_scope_enforcement():
    """Test Scope Enforcement feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Core - Scope Enforcement")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.core.scope_enforcement_engine import ScopeEnforcementEngine
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        engine = ScopeEnforcementEngine(config=config.config.get("scope", {}))
        logger.info("✓ Initialization successful")
        
        # Test is_allowed method
        is_allowed = engine.is_allowed("https://example.com/test")
        logger.info(f"✓ Scope check performed: {is_allowed}")
        
        # Verify result
        assert isinstance(is_allowed, bool), "is_allowed should return bool"
        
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
    result = asyncio.run(test_scope_enforcement())
    sys.exit(0 if result else 1)



