from siorf.detection.validator import Validator


def _finding(response_text: str, confidence: float = 0.9) -> dict:
    return {
        "vulnerability": "sqli",
        "endpoint": "https://example.test/api",
        "confidence": confidence,
        "response_text": response_text,
        "metrics": {"signature": 0.9, "reflection": 0.9},
    }


def test_is_false_positive_flags_404_response():
    """Regression test: the fp_indicators loop matched the indicator string
    and then did `pass`, so _is_false_positive always returned False for
    every response regardless of content — the FP filter enabled by default
    (fp_filter=True) provided zero actual filtering."""
    validator = Validator(config={})
    finding = _finding("HTTP/1.1 404 Not Found\n\nThe requested resource was not found")

    assert validator._is_false_positive(finding) is True


def test_is_false_positive_flags_403_response():
    validator = Validator(config={})
    finding = _finding("403 Forbidden - you do not have access to this resource")

    assert validator._is_false_positive(finding) is True


def test_is_false_positive_flags_500_response():
    validator = Validator(config={})
    finding = _finding("500 Internal Server Error")

    assert validator._is_false_positive(finding) is True


def test_is_false_positive_flags_connection_refused():
    validator = Validator(config={})
    finding = _finding("curl: connection refused")

    assert validator._is_false_positive(finding) is True


def test_is_false_positive_false_for_normal_response():
    validator = Validator(config={})
    finding = _finding("<html><body>Welcome, your order #4521 was placed</body></html>")

    assert validator._is_false_positive(finding) is False


def test_learned_fp_pattern_still_works():
    validator = Validator(config={})
    validator.add_fp_pattern("maintenance mode")
    finding = _finding("Site is currently in maintenance mode")

    assert validator._is_false_positive(finding) is True


def test_validate_rejects_finding_with_error_page_response():
    """End-to-end: validate() should mark a finding invalid (filtered) when
    its evidence response is a generic error page, now that the FP filter
    actually runs."""
    validator = Validator(config={"required_metrics": 1, "min_confidence": 0.5})
    finding = _finding("404 Not Found")

    result = validator.validate(finding)

    assert result.is_valid is False
    assert result.reason == "Filtered by FP filter"


def test_validate_accepts_finding_with_normal_response():
    validator = Validator(config={"required_metrics": 1, "min_confidence": 0.5})
    finding = _finding("<html><body>Query results: 42 rows returned</body></html>")

    result = validator.validate(finding)

    assert result.is_valid is True


def test_fp_filter_can_be_disabled():
    validator = Validator(config={"required_metrics": 1, "min_confidence": 0.5, "fp_filter": False})
    finding = _finding("404 Not Found")

    result = validator.validate(finding)

    assert result.is_valid is True
