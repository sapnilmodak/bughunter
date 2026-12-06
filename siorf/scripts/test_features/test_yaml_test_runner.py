"""
Test YAML Interpreter - Test Runner
Tests test runner initialization
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_test_runner():
    """Test Test Runner feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: YAML Interpreter - Test Runner")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.yaml_interpreter.test_runner import TestRunner
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        test_runner = TestRunner(config=config.config)
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(test_runner, 'run_test'), "run_test method missing"
        assert hasattr(test_runner, 'parser'), "parser missing"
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
    result = asyncio.run(test_test_runner())
    sys.exit(0 if result else 1)



