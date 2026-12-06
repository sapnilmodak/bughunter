"""
Test Attack Engine - Context Classifier
Tests context classification
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.utils.http_client import HTTPResponse


async def test_context_classifier():
    """Test Context Classifier feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Context Classifier")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.context_classifier import ContextClassifier
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        classifier = ContextClassifier(config=config.config.get("attack_engine", {}))
        logger.info("✓ Initialization successful")
        
        # Test classify method with mock response
        mock_response = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"<html><body>Test</body></html>",
            url="https://example.com",
            elapsed_time=0.1
        )
        
        context = classifier.classify(mock_response, param_name="q")
        logger.info(f"✓ Context classified: {context}")
        
        # Verify context
        assert isinstance(context, str), "Context should be a string"
        assert len(context) > 0, "Context should not be empty"
        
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
    result = asyncio.run(test_context_classifier())
    sys.exit(0 if result else 1)



