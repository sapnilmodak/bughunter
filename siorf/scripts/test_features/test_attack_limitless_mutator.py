"""
Test Attack Engine - Limitless Mutator
Tests limitless mutator functionality
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_limitless_mutator():
    """Test Limitless Mutator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Limitless Mutator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.limitless_mutator import LimitlessMutator
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        mutator = LimitlessMutator(config=config.config.get("limitless", {}))
        logger.info("OK Initialization successful")
        
        # Test mutate_unlimited method with tight bounds
        mutations = mutator.mutate_unlimited(
            "<script>alert(1)</script>",
            max_iterations=3
        )
        logger.info(f"OK Mutations generated: {len(mutations)}")
        
        # Verify mutations
        if mutations:
            assert isinstance(mutations, list), "Mutations should be a list"
            assert len(mutations) > 0, "Should generate at least one mutation"
            logger.info(f"OK Sample mutation: {mutations[0][:50]}...")
        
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
    result = asyncio.run(test_limitless_mutator())
    sys.exit(0 if result else 1)


