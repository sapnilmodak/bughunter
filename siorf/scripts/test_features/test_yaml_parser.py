"""
Test YAML Interpreter - Parser
Tests YAML parsing
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_yaml_parser():
    """Test YAML Parser feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: YAML Interpreter - Parser")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.yaml_interpreter.parser import YAMLParser
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        parser = YAMLParser(config=config.config)
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(parser, 'parse'), "parse method missing"
        assert hasattr(parser, 'validate'), "validate method missing"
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
    result = asyncio.run(test_yaml_parser())
    sys.exit(0 if result else 1)



