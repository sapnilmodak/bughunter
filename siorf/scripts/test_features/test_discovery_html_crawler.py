"""
Test Discovery - HTML Crawler
Tests HTML crawler initialization and basic functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_html_crawler():
    """Test HTML Crawler feature"""
    logger = Logger.get_logger(__name__)
    logger.info("=" * 60)
    logger.info("TEST: Discovery - HTML Crawler")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.discovery.html_crawler import HTMLCrawler, CrawledPage
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        crawler = HTMLCrawler(config=config.config.get("discovery", {}))
        logger.info("✓ Initialization successful")
        
        # Test basic attributes
        assert hasattr(crawler, 'crawl'), "crawl method missing"
        assert hasattr(crawler, 'http_client'), "http_client missing"
        assert hasattr(crawler, 'parser'), "parser missing"
        logger.info("✓ All required attributes present")
        
        # Test crawl method exists (don't actually crawl to avoid network dependency)
        assert callable(crawler.crawl), "crawl is not callable"
        logger.info("✓ Crawl method is callable")
        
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
    result = asyncio.run(test_html_crawler())
    sys.exit(0 if result else 1)



