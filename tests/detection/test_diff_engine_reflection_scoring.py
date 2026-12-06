from siorf.detection.diff_engine import DiffEngine


def test_exact_reflection_scores_full_confidence():
    engine = DiffEngine(config={})
    payload = "<script>alert(1)</script>"
    response = f"<html><body>{payload}</body></html>"

    assert engine._calculate_reflection(payload, response) == 1.0


def test_html_encoded_reflection_scores_partial_credit():
    """Regression test: `response_text.count(payload) > 0` gating the whole
    function is logically identical to `payload in response_text`, so the
    inner exact-match branch always fired first when that outer check was
    true — the encoded-variant branch below it could never execute. A
    payload reflected only in HTML-encoded form (i.e. properly escaped, and
    thus not exploitable as raw HTML) was always scored 0.0 for the wrong
    reason: the intended partial-credit branch was simply unreachable."""
    engine = DiffEngine(config={})
    payload = "<script>alert(1)</script>"
    encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
    response = f"<html><body>{encoded}</body></html>"

    assert engine._calculate_reflection(payload, response) == 0.7


def test_quote_encoded_reflection_scores_partial_credit():
    engine = DiffEngine(config={})
    payload = "' OR '1'='1"
    encoded = payload.replace("'", "&#39;")
    response = f"<div>{encoded}</div>"

    assert engine._calculate_reflection(payload, response) == 0.7


def test_no_reflection_scores_zero():
    engine = DiffEngine(config={})
    assert engine._calculate_reflection("<script>alert(1)</script>", "<html><body>hello</body></html>") == 0.0


def test_empty_payload_or_response_scores_zero():
    engine = DiffEngine(config={})
    assert engine._calculate_reflection("", "some response") == 0.0
    assert engine._calculate_reflection("payload", "") == 0.0
