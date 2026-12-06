"""
Test YAML Interpreter - Executor
Tests YAML execution
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_yaml_executor():
    """Test YAML Executor feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: YAML Interpreter - Executor")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.yaml_interpreter.executor import TestExecutor
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        executor = TestExecutor(config=config.config)
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(executor, 'execute'), "execute method missing"
        assert hasattr(executor, 'parser'), "parser missing"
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
    result = asyncio.run(test_yaml_executor())
    sys.exit(0 if result else 1)



