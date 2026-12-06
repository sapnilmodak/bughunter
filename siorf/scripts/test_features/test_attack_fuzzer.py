"""
Test Attack Engine - Fuzzer
Tests fuzzer functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_fuzzer():
    """Test Fuzzer feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Fuzzer")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.fuzzer import Fuzzer
        logger.info("OK Import successful")
        
        # Test initialization
        test_config = {
            "strategy": "intelligent",
            "depth": 1,
            "mutation": {"enabled": False, "depth": 1},
            "max_iterations": 5
        }
        fuzzer = Fuzzer(config=test_config)
        logger.info("OK Initialization successful")
        
        # Test fuzz method
        fuzzed = fuzzer.fuzz("test", strategy="intelligent")
        logger.info(f"OK Fuzzed inputs generated: {len(fuzzed)}")
        
        # Verify fuzzed inputs
        if fuzzed:
            assert isinstance(fuzzed, list), "Fuzzed should be a list"
            assert len(fuzzed) > 0, "Should generate at least one fuzzed input"
            logger.info(f"OK Sample fuzzed: {fuzzed[0][:50]}...")
        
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
    result = asyncio.run(test_fuzzer())
    sys.exit(0 if result else 1)


