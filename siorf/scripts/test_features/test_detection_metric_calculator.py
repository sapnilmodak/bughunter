"""
Test Detection - Metric Calculator
Tests metric calculations
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_metric_calculator():
    """Test Metric Calculator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Metric Calculator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.metric_calculator import MetricCalculator, ConfidenceResult
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        calculator = MetricCalculator(config=config.config.get("detection", {}))
        logger.info("OK Initialization successful")
        
        # Test calculate method
        metrics = {
            "reflection_score": 0.8,
            "structural_diff": 0.7,
            "signature_score": 0.9
        }
        
        result = calculator.calculate(metrics)
        logger.info(f"OK Confidence calculated: {result.overall_confidence:.2f}")
        
        # Verify result
        assert hasattr(result, 'overall_confidence'), "Result missing overall_confidence"
        assert hasattr(result, 'metric_scores'), "Result missing metric_scores"
        logger.info("OK Metric calculation result structure valid")
        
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
    result = asyncio.run(test_metric_calculator())
    sys.exit(0 if result else 1)


