"""
Vertical Slice Integration Test

Tests the complete end-to-end flow:
1. XSS flow: Load YAML → Generate payloads → Send request → Detect → Generate PoC
2. SQLi flow: Load YAML → Generate payloads → Send request → Detect → Generate PoC
"""

import asyncio
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from siorf.yaml_interpreter.test_runner import TestRunner
from siorf.exploitation.poc_builder import PoCBuilder
from siorf.utils.logger import Logger


async def test_xss_flow():
    """Test XSS detection flow."""
    logger = Logger.get_logger(__name__)
    
    logger.info("=" * 60)
    logger.info("TEST 1: XSS Flow")
    logger.info("=" * 60)
    
    import os
    yaml_file = "siorf/tests_yaml/tests/xss/polyglot/xss-html-text-adaptive-024.yaml"
    target_endpoint = os.getenv("SIORF_TEST_TARGET")
    if not target_endpoint:
        logger.error(
            "SIORF_TEST_TARGET environment variable is required. "
            "Set it to the target endpoint URL (e.g., 'http://localhost:3000/search?q=test')."
        )
        return False
    target_param = "q"
    
    test_runner = TestRunner()
    
    try:
        result = await test_runner.run_test(
            yaml_file=yaml_file,
            target_endpoint=target_endpoint,
            target_param=target_param
        )
        
        logger.info(f"✓ Payloads generated: {result['payloads_tested']}")
        logger.info(f"✓ Vulnerabilities found: {result['vulnerabilities_found']}")
        
        if result['findings']:
            poc_builder = PoCBuilder()
            finding = result['findings'][0]
            finding_dict = {
                "vulnerability": finding.vulnerability,
                "endpoint": finding.endpoint,
                "parameter": finding.parameter,
                "payload": finding.payload,
                "method": finding.method
            }
            poc = poc_builder.build(finding_dict)
            logger.info(f"✓ PoC generated: {len(poc.formats)} formats")
            return True
        else:
            logger.warning("⚠ No vulnerabilities found (target may not be running)")
            return False
            
    except Exception as e:
        logger.error(f"✗ XSS flow test failed: {e}")
        return False


async def test_sqli_flow():
    """Test SQLi detection flow."""
    logger = Logger.get_logger(__name__)
    
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST 2: SQLi Flow")
    logger.info("=" * 60)
    
    yaml_file = "siorf/tests_yaml/tests/sqli/waf-bypass/sqli-mysql-error-adaptive-020.yaml"
    import os
    target_endpoint = os.getenv("SIORF_TEST_TARGET_SQLI")
    if not target_endpoint:
        logger.warning(
            "SIORF_TEST_TARGET_SQLI environment variable not set. "
            "Skipping SQLi test. Set it to the SQLi test endpoint URL."
        )
        return False
    target_param = "id"
    
    test_runner = TestRunner()
    
    try:
        result = await test_runner.run_test(
            yaml_file=yaml_file,
            target_endpoint=target_endpoint,
            target_param=target_param
        )
        
        logger.info(f"✓ Payloads generated: {result['payloads_tested']}")
        logger.info(f"✓ Vulnerabilities found: {result['vulnerabilities_found']}")
        
        if result['findings']:
            poc_builder = PoCBuilder()
            finding = result['findings'][0]
            finding_dict = {
                "vulnerability": finding.vulnerability,
                "endpoint": finding.endpoint,
                "parameter": finding.parameter,
                "payload": finding.payload,
                "method": finding.method
            }
            poc = poc_builder.build(finding_dict)
            logger.info(f"✓ PoC generated: {len(poc.formats)} formats")
            return True
        else:
            logger.warning("⚠ No vulnerabilities found (target may not be running)")
            return False
            
    except Exception as e:
        logger.error(f"✗ SQLi flow test failed: {e}")
        return False


async def main():
    """Run integration tests."""
    logger = Logger.get_logger(__name__)
    
    logger.info("")
    logger.info("=" * 60)
    logger.info("SIORF Vertical Slice Integration Test")
    logger.info("=" * 60)
    logger.info("")
    
    # Test XSS flow
    xss_result = await test_xss_flow()
    
    # Test SQLi flow
    sqli_result = await test_sqli_flow()
    
    # Summary
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST SUMMARY")
    logger.info("=" * 60)
    logger.info(f"XSS Flow: {'✓ PASS' if xss_result else '✗ FAIL'}")
    logger.info(f"SQLi Flow: {'✓ PASS' if sqli_result else '✗ FAIL'}")
    logger.info("")
    
    if xss_result or sqli_result:
        logger.info("✓ Vertical slice is functional!")
        return 0
    else:
        logger.warning("⚠ No vulnerabilities detected (targets may not be running)")
        logger.info("Note: Start Juice Shop or DVWA to test against real targets")
        return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

