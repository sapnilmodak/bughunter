import pytest

from siorf.api.server import _is_verbose_debug_allowed


@pytest.mark.parametrize(
    "environment,expected",
    [
        ("development", True),
        ("dev", True),
        ("local", True),
        ("test", True),
        ("testing", True),
        ("DEVELOPMENT", True),  # case-insensitive
        ("  development  ", True),  # whitespace-tolerant
        ("production", False),
        ("staging", False),
        ("prod", False),
        ("", False),  # unset -> fails closed, unlike other ENVIRONMENT checks in this codebase
        ("garbage-value", False),
    ],
)
def test_verbose_debug_allowed_only_for_recognized_non_production_values(monkeypatch, environment, expected):
    """Regression test: the unhandled-exception handler used to gate raw
    exception messages/type names on `os.getenv("ENVIRONMENT", "development")
    == "production"`, so an unset ENVIRONMENT (e.g. a deployment that forgot
    to set it, despite .env.example documenting ENVIRONMENT=production as
    the intended default) silently leaked internal error details to every
    API client. This must now fail closed: only explicitly recognized
    non-production values allow verbose debug output."""
    monkeypatch.setenv("ENVIRONMENT", environment)
    assert _is_verbose_debug_allowed() is expected


def test_verbose_debug_allowed_defaults_to_false_when_unset(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    assert _is_verbose_debug_allowed() is False
