"""
Test Discovery - Surface Mapper Enrichment
Validates ownership/resource hints.
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.discovery.surface_mapper import SurfaceMapper


async def test_surface_mapper_enrichment():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Discovery - Surface Mapper Enrichment")
    logger.info("=" * 60)

    try:
        mapper = SurfaceMapper()
        endpoints = [
            {"url": "https://example.com/api/users/123", "method": "GET", "parameters": ["user_id"]},
            {"url": "https://example.com/orders/987", "method": "GET", "parameters": []}
        ]
        model = mapper.build_surface(endpoints)
        ep = model.endpoints[0]
        assert ep.likely_user_resource is True
        assert "user_id" in ep.owner_params
        logger.info("OK Surface mapper enriches ownership hints")
        return True
    except Exception as e:
        logger.error(f"FAIL Surface mapper enrichment test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_surface_mapper_enrichment())
    sys.exit(0 if result else 1)

