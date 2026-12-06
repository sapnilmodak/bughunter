"""
Test Orchestrator - Rehydrate
Ensures jobs are reloaded from storage on startup.
"""

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.controller.orchestrator import Orchestrator


async def test_orchestrator_rehydrate():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Orchestrator - Rehydrate")
    logger.info("=" * 60)

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "siorf_test.db"
            config = {"storage": {"database_path": str(db_path)}}
            orch1 = Orchestrator(config=config)
            orch2 = None
            try:
                job = await orch1.create_scan_job("https://example.com", config={})

                # Create new orchestrator instance to rehydrate
                orch2 = Orchestrator(config=config)
                loaded = await orch2.get_job_status(job.job_id)

                assert loaded is not None, "Job not rehydrated"
                assert loaded.job_id == job.job_id
            finally:
                try:
                    await orch1.job_queue.shutdown()
                except Exception:
                    pass
                try:
                    await orch1.storage.close()
                except Exception:
                    pass
                if orch2:
                    try:
                        await orch2.job_queue.shutdown()
                    except Exception:
                        pass
                    try:
                        await orch2.storage.close()
                    except Exception:
                        pass

        logger.info("OK Orchestrator rehydrate works")
        return True
    except Exception as e:
        logger.error(f"FAIL Orchestrator rehydrate failed: {e}")
        import traceback
        traceback.print_exc()
        return False


if __name__ == "__main__":
    result = asyncio.run(test_orchestrator_rehydrate())
    sys.exit(0 if result else 1)

