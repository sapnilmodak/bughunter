"""
Test Auth - Role Contexts
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.discovery.auth_handler import AuthHandler


async def test_auth_role_contexts():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Auth - Role Contexts")
    logger.info("=" * 60)

    try:
        config = {"roles": [{"name": "user", "headers": {"Authorization": "Bearer x"}}]}
        handler = AuthHandler(config=config)
        roles = handler.build_role_contexts()
        assert roles and roles[0].name == "user"
        logger.info("OK Role contexts created")
        return True
    except Exception as e:
        logger.error(f"FAIL Auth role contexts test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_auth_role_contexts())
    sys.exit(0 if result else 1)

