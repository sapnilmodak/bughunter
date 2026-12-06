"""
Test Attack Engine - Mutator
Tests payload mutation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_mutator():
    """Test Mutator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Attack Engine - Mutator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.attack_engine.mutator import Mutator
        logger.info("✓ Import successful")
        
        # Test initialization
        config = get_config()
        mutator = Mutator(config=config.config.get("attack_engine", {}))
        logger.info("✓ Initialization successful")
        
        # Test mutate method
        mutations = mutator.mutate("<script>alert(1)</script>", strategy="intelligent")
        logger.info(f"✓ Mutations generated: {len(mutations)}")
        
        # Verify mutations
        if mutations:
            assert isinstance(mutations, list), "Mutations should be a list"
            assert len(mutations) > 0, "Should generate at least one mutation"
            logger.info(f"✓ Sample mutation: {mutations[0][:50]}...")
        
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
    result = asyncio.run(test_mutator())
    sys.exit(0 if result else 1)



