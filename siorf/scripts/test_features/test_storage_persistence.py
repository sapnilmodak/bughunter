"""
Test Storage - Persistence
Validates job persistence and retrieval.
"""

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.storage.database import Database


async def test_storage_persistence():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Storage - Persistence")
    logger.info("=" * 60)

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "siorf_test.db"
            db = Database(db_path=str(db_path))
            await db.connect()

            job = {
                "job_id": "job_test_1",
                "target": "https://example.com",
                "state": "pending",
                "config": {"depth": "1"},
                "progress": {"phase": "pending"},
                "stats": {},
                "findings": [],
                "report": None,
                "created_at": 1.0,
                "updated_at": 1.0,
            }
            await db.upsert_job(job)
            stored = await db.get_job("job_test_1")

            assert stored is not None, "Stored job not found"
            assert stored["job_id"] == "job_test_1"
            assert stored["state"] == "pending"

            await db.close()

        logger.info("OK Storage persistence works")
        return True
    except Exception as e:
        logger.error(f"FAIL Storage persistence failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_storage_persistence())
    sys.exit(0 if result else 1)

