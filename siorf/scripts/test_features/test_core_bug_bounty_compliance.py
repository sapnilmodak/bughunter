"""
Test Core - Bug Bounty Compliance
Tests compliance checks
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_bug_bounty_compliance():
    """Test Bug Bounty Compliance feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Core - Bug Bounty Compliance")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.core.bug_bounty_compliance import BugBountyCompliance
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        compliance = BugBountyCompliance(config=config.config.get("compliance", {}))
        logger.info("OK Initialization successful")
        
        # Test basic attributes
        assert hasattr(compliance, 'validate_before_scan'), "validate_before_scan method missing"
        assert hasattr(compliance, 'validate_request'), "validate_request method missing"
        assert hasattr(compliance, 'scope_enforcement'), "scope_enforcement missing"
        logger.info("OK All required attributes present")
        
        logger.info("OK All tests passed")
        return True
        
    except ImportError as e:
        logger.error(f"FAIL Import failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    except Exception as e:
        logger.error(f"FAIL Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_bug_bounty_compliance())
    sys.exit(0 if result else 1)


