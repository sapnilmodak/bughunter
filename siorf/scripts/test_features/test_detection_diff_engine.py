"""
Test Detection - Diff Engine
Tests diff comparison functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.utils.http_client import HTTPResponse
from siorf.detection.baseline_collector import Baseline


async def test_diff_engine():
    """Test Diff Engine feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Diff Engine")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.diff_engine import DiffEngine, DiffResult
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        diff_engine = DiffEngine(config=config.config.get("detection", {}))
        logger.info("✓ Initialization successful")
        
        # Create mock baseline and response
        baseline = Baseline(
            endpoint="https://example.com",
            method="GET",
            mean_time=0.1,
            std_time=0.01
        )
        
        test_response = HTTPResponse(
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"<html>Test<script>alert(1)</script></html>",
            url="https://example.com",
            elapsed_time=0.15
        )
        
        # Test diff method
        diff = diff_engine.diff(baseline, test_response, "<script>alert(1)</script>")
        logger.info(f"✓ Diff calculated: confidence={diff.confidence:.2f}")
        
        # Verify diff result
        assert hasattr(diff, 'reflection_score'), "Diff missing reflection_score"
        assert hasattr(diff, 'confidence'), "Diff missing confidence"
        logger.info("✓ Diff structure valid")
        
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
    result = asyncio.run(test_diff_engine())
    sys.exit(0 if result else 1)



