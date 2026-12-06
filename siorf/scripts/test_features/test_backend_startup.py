"""
Test Backend Startup - Uvicorn
Starts FastAPI app and ensures no startup errors.
"""

import asyncio
import sys
import subprocess
import time
import socket
from pathlib import Path
from urllib.request import urlopen
from urllib.error import URLError

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger


def _find_free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def test_backend_startup() -> bool:
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Backend Startup - Uvicorn")
    logger.info("=" * 60)

    port = _find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    startup_timeout = 10

    try:
        # Use module invocation to avoid shell dependency
        cmd = [
            sys.executable,
            "-m",
            "uvicorn",
            "siorf.api.server:create_app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ]

        logger.info("OK Starting backend")
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        start = time.time()
        ready = False
        last_err = ""
        while time.time() - start < startup_timeout:
            if proc.poll() is not None:
                # Process exited early
                out, err = proc.communicate(timeout=1)
                last_err = err.strip() if err else out.strip()
                raise RuntimeError(last_err or "Backend exited before ready")

            try:
                with urlopen(f"{base_url}/api/docs", timeout=1) as resp:
                    if resp.status == 200:
                        ready = True
                        break
            except URLError:
                await asyncio.sleep(0.2)

        if not ready:
            raise RuntimeError("Backend did not become ready in time")

        logger.info("OK Backend ready")
        return True

    except FileNotFoundError as e:
        logger.error(f"FAIL Uvicorn not available: {e}")
        return False
    except Exception as e:
        logger.error(f"FAIL Backend startup test failed: {e}")
        return False
    finally:
        try:
            if "proc" in locals() and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()
        except Exception:
            pass


if __name__ == "__main__":
    result = asyncio.run(test_backend_startup())
    sys.exit(0 if result else 1)
