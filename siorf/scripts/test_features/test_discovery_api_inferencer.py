"""
Test Discovery - API Inferencer
Tests API inference functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_api_inferencer():
    """Test API Inferencer feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Discovery - API Inferencer")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.discovery.api_inferencer import APIInferencer, APISchema
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        inferencer = APIInferencer(config=config.config.get("discovery", {}))
        logger.info("✓ Initialization successful")
        
        # Test schema inference with mock data
        mock_responses = [
            {"id": 1, "name": "test", "email": "test@example.com"},
            {"id": 2, "name": "test2", "email": "test2@example.com"}
        ]
        
        schema = inferencer.infer_schema(mock_responses, "/api/users")
        logger.info(f"✓ Schema inference completed")
        
        # Verify schema structure
        assert hasattr(schema, 'endpoint'), "Schema missing endpoint"
        assert hasattr(schema, 'method'), "Schema missing method"
        assert hasattr(schema, 'parameters'), "Schema missing parameters"
        logger.info(f"✓ Schema structure valid: {schema.endpoint}")
        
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
    result = asyncio.run(test_api_inferencer())
    sys.exit(0 if result else 1)



