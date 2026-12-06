"""
Test Detection - Signature Matcher
Tests signature matching functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.utils.http_client import HTTPResponse


async def test_signature_matcher():
    """Test Signature Matcher feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Signature Matcher")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.signature_matcher import SignatureMatcher
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        matcher = SignatureMatcher(config=config.config.get("detection", {}))
        logger.info("OK Initialization successful")
        
        # Test match method
        response = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"Error: You have an error in your SQL syntax",
            url="https://example.com",
            elapsed_time=0.1
        )
        matches = matcher.match(response)
        logger.info(f"OK Signatures checked, matches: {len(matches)}")
        
        # Verify matches
        if matches:
            match = matches[0]
            assert hasattr(match, 'signature_type'), "Match missing signature_type"
            assert hasattr(match, 'confidence'), "Match missing confidence"
            logger.info(f"OK Match found: {match.signature_type}")
        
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
    result = asyncio.run(test_signature_matcher())
    sys.exit(0 if result else 1)


