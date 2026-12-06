"""
Master Test Runner - Runs all individual feature tests
Executes all test scripts and provides a summary report
"""

import asyncio
import sys
import subprocess
from pathlib import Path
from typing import List, Tuple

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger


async def run_test_script(script_path: Path) -> Tuple[str, bool, str]:
    """
    Run a single test script.
    
    Args:
        script_path: Path to test script
        
    Returns:
        Tuple of (script_name, success)
    """
    try:
        result = subprocess.run(
            [sys.executable, str(script_path)],
            capture_output=True,
            text=True,
            timeout=30
        )
        stderr_output = result.stderr.strip() if result.stderr else ""
        return (script_path.name, result.returncode == 0, stderr_output)
    except subprocess.TimeoutExpired:
        return (script_path.name, False, "Timeout expired")
    except Exception as e:
        return (script_path.name, False, str(e))


async def main():
    """Run all feature tests"""
    logger = Logger.get_logger(__name__)
    
    logger.info("")
    logger.info("=" * 60)
    logger.info("SIORF Individual Feature Testing - Master Runner")
    logger.info("=" * 60)
    logger.info("")
    
    # Get all test scripts
    test_dir = Path(__file__).parent
    test_scripts = sorted(test_dir.glob("test_*.py"))
    
    # Exclude this file
    test_scripts = [s for s in test_scripts if s.name != "test_all_features.py"]
    
    logger.info(f"Found {len(test_scripts)} test scripts")
    logger.info("")
    
    # Run all tests
    results = []
    for script in test_scripts:
        logger.info(f"Running {script.name}...")
        success = await run_test_script(script)
        results.append(success)
        status = "OK PASS" if success[1] else "FAIL"
        logger.info(f"  {status}: {success[0]}")
        if not success[1] and success[2]:
            logger.info(f"  Error: {success[2]}")
    
    # Summary
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST SUMMARY")
    logger.info("=" * 60)
    
    passed = sum(1 for _, success, _ in results if success)
    failed = len(results) - passed
    
    logger.info(f"Total tests: {len(results)}")
    logger.info(f"Passed: {passed}")
    logger.info(f"Failed: {failed}")
    logger.info("")
    
    if failed > 0:
        logger.info("Failed tests:")
        for name, success, _ in results:
            if not success:
                logger.info(f"  FAIL {name}")
        logger.info("")
    
    # Exit code
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))


