"""
First Real Scan Script

Runs an XSS YAML test against a target URL from SIORF_TEST_TARGET (required).
"""

import asyncio
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from siorf.yaml_interpreter.test_runner import TestRunner
from siorf.exploitation.poc_builder import PoCBuilder
from siorf.utils.logger import Logger


async def main():
    """Run first scan."""
    logger = Logger.get_logger(__name__)
    
    import os
    # Configuration
    yaml_file = "siorf/tests_yaml/tests/xss/polyglot/xss-html-text-adaptive-024.yaml"
    target_endpoint = os.getenv("SIORF_TEST_TARGET")
    if not target_endpoint:
        logger.error(
            "SIORF_TEST_TARGET environment variable is required. "
            "Set it to the target endpoint URL (e.g., 'http://localhost:3000/search?q=test')."
        )
        return 1
    target_param = "q"
    
    logger.info("=" * 60)
    logger.info("SIORF First Real Scan")
    logger.info("=" * 60)
    logger.info(f"YAML Test: {yaml_file}")
    logger.info(f"Target: {target_endpoint}")
    logger.info(f"Parameter: {target_param}")
    logger.info("")
    
    # Initialize test runner
    test_runner = TestRunner()
    
    try:
        # Run test
        result = await test_runner.run_test(
            yaml_file=yaml_file,
            target_endpoint=target_endpoint,
            target_param=target_param
        )
        
        # Print results
        logger.info("")
        logger.info("=" * 60)
        logger.info("SCAN RESULTS")
        logger.info("=" * 60)
        logger.info(f"Test ID: {result['test_id']}")
        logger.info(f"Endpoint: {result['endpoint']}")
        logger.info(f"Payloads Tested: {result['payloads_tested']}")
        logger.info(f"Vulnerabilities Found: {result['vulnerabilities_found']}")
        logger.info("")
        
        # Generate PoCs for findings
        if result['findings']:
            logger.info("FINDINGS:")
            logger.info("")
            poc_builder = PoCBuilder()
            
            for i, finding in enumerate(result['findings'], 1):
                logger.info(f"Finding #{i}: {finding.vulnerability.upper()}")
                logger.info(f"  Endpoint: {finding.endpoint}")
                logger.info(f"  Parameter: {finding.parameter}")
                logger.info(f"  Payload: {finding.payload}")
                logger.info(f"  Confidence: {finding.confidence:.2%}")
                logger.info(f"  Severity: {finding.severity.upper()}")
                logger.info("")
                
                # Generate PoC
                poc = poc_builder.build(
                    finding={
                        "vulnerability": finding.vulnerability,
                        "endpoint": finding.endpoint,
                        "parameter": finding.parameter,
                        "payload": finding.payload,
                        "method": finding.method
                    }
                )
                
                logger.info("  Proof of Concept:")
                logger.info("")
                logger.info("  cURL:")
                logger.info(f"    {poc.formats.get('curl', '')}")
                logger.info("")
                logger.info("  Python:")
                logger.info(f"    {poc.formats.get('python', '')}")
                logger.info("")
                logger.info("-" * 60)
                logger.info("")
        else:
            logger.info("No vulnerabilities found.")
            logger.info("")
            logger.info("Note: Make sure the target application is running.")
            logger.info("For Juice Shop: docker run -p 3000:3000 bkimminich/juice-shop")
        
    except Exception as e:
        logger.error(f"Scan failed: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))

