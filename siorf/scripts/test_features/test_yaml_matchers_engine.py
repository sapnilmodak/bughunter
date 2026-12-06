"""
Test YAML Interpreter - Matchers Engine
Tests matchers engine
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.utils.http_client import HTTPResponse


async def test_matchers_engine():
    """Test Matchers Engine feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: YAML Interpreter - Matchers Engine")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.yaml_interpreter.matchers_engine import MatchersEngine
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        engine = MatchersEngine(config=config.config)
        logger.info("✓ Initialization successful")
        
        # Test evaluate_matchers with mock response
        mock_response = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"<html>Test</html>",
            url="https://example.com",
            elapsed_time=0.1
        )
        
        matchers_config = [{"type": "status-code", "status": 200}]
        results = engine.evaluate_matchers(mock_response, matchers_config)
        logger.info(f"✓ Matchers evaluated: {len(results)} results")
        
        # Verify results
        if results:
            assert hasattr(results[0], 'matched'), "Result missing matched"
            logger.info("✓ Matcher result structure valid")
        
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
    result = asyncio.run(test_matchers_engine())
    sys.exit(0 if result else 1)



