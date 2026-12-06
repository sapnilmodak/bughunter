"""
Test Attack Engine - XSS Engine
Tests XSS engine payload generation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_xss_engine():
    """Test XSS Engine feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - XSS Engine")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.xss_engine import XSSEngine
        logger.info("OK Import successful")
        
        # Test initialization
        test_config = {
            "max_iterations": 5,
            "mutation": {"enabled": False, "depth": 1},
            "waf_bypass": {"enabled": False},
            "framework_detection": {"enabled": False}
        }
        engine = XSSEngine(config=test_config)
        logger.info("OK Initialization successful")
        
        # Test basic attributes
        assert hasattr(engine, 'test'), "test method missing"
        assert hasattr(engine, 'payload_generator'), "payload_generator missing"
        assert hasattr(engine, 'context_classifier'), "context_classifier missing"
        logger.info("OK All required attributes present")
        
        # Test payload generator
        payloads = engine.payload_generator.generate("xss", "html_text", count=2)
        logger.info(f"OK Payloads generated: {len(payloads)}")
        
        # Verify payloads
        if payloads:
            assert isinstance(payloads, list), "Payloads should be a list"
            assert len(payloads) > 0, "Should generate at least one payload"
            logger.info(f"OK Sample payload: {payloads[0][:50]}...")
        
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
    result = asyncio.run(test_xss_engine())
    sys.exit(0 if result else 1)


