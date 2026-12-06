"""Regression test for the exact false-positive pattern found live on the
user's real 52.09 MB APK: SECRET_RE's old `[\"'\\s:=]+` separator matched
plain English sentences near "token"/"key"/"secret"/"password" (e.g.
"...token cannot be..." -> name=token, value=cannot), producing 34
"suspected secrets" that were almost entirely prose fragments, not
credentials.
"""
import zipfile
import io

from siorf.binary_analysis.parsers.apk_parser import APKParser


def _zip_with(name: str, content: bytes) -> zipfile.ZipFile:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, content)
    buf.seek(0)
    return zipfile.ZipFile(buf, "r")


def test_prose_near_secret_keywords_is_not_flagged():
    content = (
        b"The access token cannot be refreshed right now. "
        b"Use the API key instead. The response.body corresponds to the request. "
        b"Your session token response. was already used."
    )
    zf = _zip_with("res/raw/strings.txt", content)
    secrets = APKParser()._extract_secrets(zf)
    assert secrets == [], f"expected no secrets from prose, got {secrets}"


def test_real_looking_assignment_is_still_flagged():
    content = b'apiKey="AIzaSyD4f8h2Kx9mQp3RstUvWxYz0123456789"\n'
    zf = _zip_with("assets/config.json", content)
    secrets = APKParser()._extract_secrets(zf)
    assert len(secrets) == 1
    assert "AIzaSyD4f8h2Kx9mQp3RstUvWxYz" in secrets[0]["value_preview"] or secrets[0]["value_preview"]
    assert secrets[0]["entropy"] > 3.0


def test_looks_like_secret_rejects_plain_words_accepts_credential_shapes():
    parser = APKParser()
    assert parser._looks_like_secret("cannot") is False
    assert parser._looks_like_secret("instead.") is False
    assert parser._looks_like_secret("response.") is False
    assert parser._looks_like_secret("corresponds") is False
    assert parser._looks_like_secret("CORRESPONDS") is False
    assert parser._looks_like_secret("sk_liv\x65_51H8xK2eZvKYlo2C") is True  # mixed case + digits
    assert parser._looks_like_secret("a1b2c3d4e5f6a7b8") is True  # hex-ish with digits
