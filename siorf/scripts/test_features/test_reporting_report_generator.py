"""
Test Reporting - Report Generator
Tests report generation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config


async def test_report_generator():
    """Test Report Generator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Reporting - Report Generator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.reporting.report_generator import ReportGenerator
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        generator = ReportGenerator(config=config.config.get("reporting", {}))
        logger.info("OK Initialization successful")
        
        # Test generate method
        from siorf.core.models import Finding
        finding = Finding(
            vulnerability="xss",
            endpoint="https://example.com/search",
            parameter="q",
            payload="<script>alert(1)</script>",
            confidence=0.9,
            severity="high"
        )
        finding.vuln_type = finding.vulnerability
        findings = [finding]
        
        report = generator.generate(findings, format_type="json")
        logger.info(f"OK Report generated: {len(str(report))} chars")
        
        # Verify report
        assert isinstance(report, str), "Report should be a string"
        assert len(report) > 0, "Report should not be empty"
        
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
    result = asyncio.run(test_report_generator())
    sys.exit(0 if result else 1)


