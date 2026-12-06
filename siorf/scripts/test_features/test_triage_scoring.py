"""
Test Detection - Triage Scoring
"""

import asyncio
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent.parent))

from siorf.utils.logger import Logger
from siorf.detection.triage import Triage


async def test_triage_scoring():
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Triage Scoring")
    logger.info("=" * 60)

    try:
        triage = Triage(config={"enabled": True, "llm_enabled": False})
        finding = {"confidence": 0.6, "severity": "high"}
        result = triage.score(finding)
        assert result["triage_score"] >= 0.6
        logger.info("OK Triage scoring works")
        return True
    except Exception as e:
        logger.error(f"FAIL Triage scoring test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def _sample(status_code, is_kev, cvss_score, has_error, label):
    # is_kev/cvss_score are baked directly into the response dict here so
    # MLPatternRecognizer.train_model()/predict_vulnerability() (which read
    # response["is_kev"]/response["cvss_score"] directly - see
    # _extract_features()) see a real mix of KEV/non-KEV training examples.
    # This is distinct from Triage._ml_anomaly_signal(), which instead
    # derives those same two keys from finding["feed_intelligence"] when
    # scoring a live finding - see the dedicated feed_intelligence-vs-plain
    # comparison in test_triage_ml_combined_signal_with_kev() below.
    return {
        "status_code": status_code,
        "headers": {"content-type": "text/html", "server": "nginx"},
        "body": "<html>error traceback stack trace</html>" if has_error else "<html>ok</html>",
        "elapsed_time": 0.05,
        "is_kev": is_kev,
        "cvss_score": cvss_score,
    }


async def test_triage_ml_fallback_when_untrained():
    """
    Before any model has been trained, the combined ML signal must behave
    exactly like the old heuristic-only path (safe fallback requirement).
    """
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Triage ML fallback (untrained model)")
    logger.info("=" * 60)

    try:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = str(Path(tmp) / "untrained_model.pkl")
            triage = Triage(config={
                "enabled": True,
                "llm_enabled": False,
            })
            triage.ml_enabled = True
            from siorf.core.ml_pattern_recognizer import MLPatternRecognizer
            triage._ml_recognizer = MLPatternRecognizer(config={"enabled": True, "model_path": model_path})
            assert triage._ml_recognizer.model_trained is False

            finding = {
                "confidence": 0.5,
                "severity": "medium",
                "test_results": _sample(200, False, 0.0, False, "normal"),
            }
            result = triage.score(finding)
            assert "+ml" not in result["source"], f"untrained ML must contribute nothing, got source={result['source']}"
            logger.info("OK Triage ignores ML when no model is trained")
            return True
    except Exception as e:
        logger.error(f"FAIL Triage ML fallback test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


async def test_triage_ml_combined_signal_with_kev():
    """
    After training a real model, Triage.score() must combine the trained
    sklearn signal with the heuristic signal (not switch to trained-only),
    and a KEV/high-CVSS finding should score at or above the same finding
    without that feed intelligence.
    """
    logger = Logger.get_logger(__name__)
    logger.info("")
    logger.info("=" * 60)
    logger.info("TEST: Detection - Triage combined ML signal (trained model + KEV)")
    logger.info("=" * 60)

    try:
        from siorf.core.ml_pattern_recognizer import MLPatternRecognizer

        with tempfile.TemporaryDirectory() as tmp:
            model_path = str(Path(tmp) / "trained_model.pkl")
            recognizer = MLPatternRecognizer(config={"enabled": True, "model_path": model_path})

            # Small but mixed training batch: some clearly-normal samples,
            # some clearly-vulnerable (KEV, high CVSS, error signatures) -
            # enough for IsolationForest.fit() to run without error.
            training_data = (
                [_sample(200, False, 0.0, False, "normal") for _ in range(15)]
                + [_sample(200, True, 9.8, True, "vulnerable") for _ in range(15)]
            )
            trained = recognizer.train_model(training_data)
            assert trained, "expected train_model() to succeed on a mixed synthetic batch"
            assert recognizer.model_trained is True

            triage = Triage(config={"enabled": True, "llm_enabled": False})
            triage.ml_enabled = True
            triage._ml_recognizer = recognizer

            base_finding = {
                "confidence": 0.55,
                "severity": "medium",
                "test_results": _sample(200, True, 9.8, True, "vulnerable"),
            }
            kev_finding = dict(base_finding, feed_intelligence={
                "kev": True,
                "records": [{"cvss_score": 9.8}],
                "sources": ["cisa_kev"],
            })
            plain_finding = dict(base_finding, feed_intelligence={})

            kev_result = triage.score(kev_finding)
            plain_result = triage.score(plain_finding)

            assert "+ml" in kev_result["source"], f"expected combined ML signal, got source={kev_result['source']}"
            assert kev_result["triage_score"] >= plain_result["triage_score"], (
                f"expected KEV-backed finding to score >= plain finding: "
                f"{kev_result['triage_score']} vs {plain_result['triage_score']}"
            )
            logger.info(
                f"OK Combined ML signal active (kev_score={kev_result['triage_score']}, "
                f"plain_score={plain_result['triage_score']})"
            )
            return True
    except Exception as e:
        logger.error(f"FAIL Triage combined ML signal test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


async def _run_all():
    results = [
        await test_triage_scoring(),
        await test_triage_ml_fallback_when_untrained(),
        await test_triage_ml_combined_signal_with_kev(),
    ]
    return all(results)


if __name__ == "__main__":
    result = asyncio.run(_run_all())
    sys.exit(0 if result else 1)

