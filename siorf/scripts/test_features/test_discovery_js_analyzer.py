"""
Test Discovery - JS Analyzer
Tests JS analyzer with sample JS code
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_js_analyzer():
    """Test JS Analyzer feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Discovery - JS Analyzer")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.discovery.js_analyzer import JSAnalyzer, DiscoveredEndpoint
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        analyzer = JSAnalyzer(config=config.config.get("discovery", {}))
        logger.info("✓ Initialization successful")
        
        # Test analyze method
        js_code = """
        function test() {
            fetch('/api/users');
            var xhr = new XMLHttpRequest();
            xhr.open('POST', '/api/login');
        }
        """
        result = analyzer.analyze(js_code, base_url="https://example.com")
        logger.info(f"✓ Analysis completed, found {len(result)} endpoints")
        
        # Verify result structure
        if result:
            endpoint = result[0]
            assert hasattr(endpoint, 'url'), "Endpoint missing url"
            assert hasattr(endpoint, 'method'), "Endpoint missing method"
            assert hasattr(endpoint, 'source'), "Endpoint missing source"
            logger.info(f"✓ Endpoint structure valid: {endpoint.url}")
        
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
    result = asyncio.run(test_js_analyzer())
    sys.exit(0 if result else 1)



