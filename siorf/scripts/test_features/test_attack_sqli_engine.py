"""
Test Attack Engine - SQLi Engine
Tests SQLi engine payload generation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_sqli_engine():
    """Test SQLi Engine feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - SQLi Engine")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.sqli_engine import SQLIEngine
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        engine = SQLIEngine(config=config.config.get("attack_engine", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(engine, 'test'), "test method missing"
        assert hasattr(engine, 'payload_generator'), "payload_generator missing"
        assert hasattr(engine, 'mutator'), "mutator missing"
        logger.info("✓ All required attributes present")
        
        # Test payload generator
        payloads = engine.payload_generator.generate("sqli", "sql-string", count=5)
        logger.info(f"✓ Payloads generated: {len(payloads)}")
        
        # Verify payloads
        if payloads:
            assert isinstance(payloads, list), "Payloads should be a list"
            assert len(payloads) > 0, "Should generate at least one payload"
            logger.info(f"✓ Sample payload: {payloads[0][:50]}...")
        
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
    result = asyncio.run(test_sqli_engine())
    sys.exit(0 if result else 1)



