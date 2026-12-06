"""
Test Detection - Validator
Tests validation logic
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_validator():
    """Test Validator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Validator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.detection.validator import Validator, ValidationResult
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        validator = Validator(config=config.config.get("detection", {}))
        logger.info("✓ Initialization successful")
        
        # Test validate method with mock finding
        mock_finding = {
            "metrics": {
                "reflection_score": 0.8,
                "structural_diff": 0.7,
                "signature_score": 0.9
            }
        }
        
        result = validator.validate(mock_finding)
        logger.info(f"✓ Validation completed: is_valid={result.is_valid}")
        
        # Verify result
        assert hasattr(result, 'is_valid'), "Result missing is_valid"
        assert hasattr(result, 'confidence'), "Result missing confidence"
        logger.info("✓ Validation result structure valid")
        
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
    result = asyncio.run(test_validator())
    sys.exit(0 if result else 1)



