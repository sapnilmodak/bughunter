"""
Test Discovery - Surface Mapper
Tests surface mapping functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_surface_mapper():
    """Test Surface Mapper feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Discovery - Surface Mapper")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.discovery.surface_mapper import SurfaceMapper, SurfaceModel, Endpoint
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        mapper = SurfaceMapper(config=config.config.get("discovery", {}))
        logger.info("✓ Initialization successful")
        
        # Test surface building with mock endpoints
        mock_endpoints = [
            {"url": "/api/users", "method": "GET", "parameters": ["id"]},
            {"url": "/api/login", "method": "POST", "parameters": ["username", "password"]}
        ]
        
        surface = mapper.build_surface(mock_endpoints)
        logger.info(f"✓ Surface model built: {len(surface.endpoints)} endpoints")
        
        # Verify surface structure
        assert hasattr(surface, 'endpoints'), "Surface missing endpoints"
        assert hasattr(surface, 'graph'), "Surface missing graph"
        logger.info("✓ Surface structure valid")
        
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
    result = asyncio.run(test_surface_mapper())
    sys.exit(0 if result else 1)



