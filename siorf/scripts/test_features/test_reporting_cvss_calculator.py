"""
Test Reporting - CVSS Calculator
Tests CVSS calculation
"""

import asyncio
import sys
from pathlib import Path

# Add parent to path
sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.config import get_config
from siorf.core.models import Finding


async def test_cvss_calculator():
    """Test CVSS Calculator feature"""
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Reporting - CVSS Calculator")
    logger.info("=" * 60)
    
    try:
        # Test import
        from siorf.reporting.cvss_calculator import CVSSCalculator, CVSSScore
        logger.info("OK Import successful")
        
        # Test initialization
        config = get_config()
        calculator = CVSSCalculator(config=config.config.get("reporting", {}))
        logger.info("OK Initialization successful")
        
        # Test calculate_cvss with mock finding
        finding = Finding(
            vulnerability="xss",
            endpoint="https://example.com/search",
            parameter="q",
            payload="<script>alert(1)</script>",
            confidence=0.9,
            severity="high"
        )
        
        # CVSS calculator expects "vuln_type" attribute
        finding.vuln_type = finding.vulnerability
        score = calculator.calculate_cvss(finding)
        logger.info(f"OK CVSS score calculated: {score.base_score:.2f}")
        
        # Verify score
        assert hasattr(score, 'base_score'), "Score missing base_score"
        assert hasattr(score, 'severity'), "Score missing severity"
        logger.info("OK CVSS score structure valid")
        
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
    result = asyncio.run(test_cvss_calculator())
    sys.exit(0 if result else 1)


