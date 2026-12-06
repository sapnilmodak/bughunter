"""
Test Attack Engine - Payload Generator
Tests payload generation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_payload_generator():
    """Test Payload Generator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Payload Generator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.payload_generator import PayloadGenerator
        logger.info("OK Import successful")
        
        # Test initialization
        test_config = {
            "max_iterations": 5,
            "mutation": {"enabled": False, "depth": 1},
            "waf_bypass": {"enabled": False},
            "framework_detection": {"enabled": False}
        }
        generator = PayloadGenerator(config=test_config)
        logger.info("OK Initialization successful")
        
        # Test generate method for XSS
        xss_payloads = generator.generate("xss", "html_text", count=2)
        logger.info(f"OK XSS payloads generated: {len(xss_payloads)}")
        
        # Test generate method for SQLi
        sqli_payloads = generator.generate("sqli", "sql-string", count=2)
        logger.info(f"OK SQLi payloads generated: {len(sqli_payloads)}")
        
        # Verify payloads
        if xss_payloads:
            assert isinstance(xss_payloads, list), "Payloads should be a list"
            assert len(xss_payloads) > 0, "Should generate at least one payload"
            logger.info(f"OK Sample XSS payload: {xss_payloads[0][:50]}...")
        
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
    result = asyncio.run(test_payload_generator())
    sys.exit(0 if result else 1)


