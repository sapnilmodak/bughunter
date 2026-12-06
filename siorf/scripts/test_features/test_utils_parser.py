"""
Test Utils - Parser
Tests HTML/JS parsing
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger


async def test_parser():
    """Test Parser feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Utils - Parser")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.utils.parser import Parser
        logger.info("✓ Import successful")
        
        # Test initialization
        parser = Parser()
        logger.info("✓ Initialization successful")
        
        # Test parse_html
        html = "<html><body><a href='/test'>Link</a></body></html>"
        result = parser.parse_html(html)
        logger.info(f"✓ HTML parsed: {len(result.get('links', []))} links found")
        
        # Verify result
        assert hasattr(result, 'get'), "Result should be a dict"
        assert 'links' in result, "Result missing links"
        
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
    result = asyncio.run(test_parser())
    sys.exit(0 if result else 1)



