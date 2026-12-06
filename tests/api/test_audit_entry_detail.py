"""AuditEntry must tolerate a double-encoded `detail`: one such row broke the audit listing and the anomaly-detection loop for everyone."""
import json

import pytest

from siorf.api.models import AuditEntry


def entry(detail):
    return AuditEntry(id=1, actor="a", action="x", detail=detail, created_at=1.0)


def test_dict_is_unchanged_and_none_is_empty():
    assert entry({"k": 1}).detail == {"k": 1}
    assert entry(None).detail == {}


def test_json_string_and_double_encoded_string_are_decoded():
    inner = {"workspace_id": "w1", "expires_at": None}
    assert entry(json.dumps(inner)).detail == inner
    assert entry(json.dumps(json.dumps(inner))).detail == inner


@pytest.mark.parametrize("bad", ["not json at all", "[1, 2]", 42])
def test_non_object_values_are_kept_not_fatal(bad):
    assert "raw" in entry(bad).detail
