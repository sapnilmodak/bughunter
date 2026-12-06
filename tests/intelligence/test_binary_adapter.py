"""Unit tests for the BinaryAnalysisAdapter (binary analyses -> `binary` intelligence assets)."""

import json

import pytest

from siorf.intelligence.adapters import ADAPTERS, BinaryAnalysisAdapter
from siorf.intelligence.records import Record, RecordError


def _row(results, file_hash="ABCDEF0123", file_path=r"C:\downloads\7z2606-x64.exe"):
    return {
        "analysis_id": "an-1",
        "file_path": file_path,
        "file_hash": file_hash,
        "results": json.dumps(results) if not isinstance(results, str) else results,
        "created_at": 1000.0,
        "updated_at": 2000.0,
    }


def test_registered():
    assert "binary-analyses" in ADAPTERS
    assert isinstance(ADAPTERS["binary-analyses"], BinaryAnalysisAdapter)
    assert ADAPTERS["binary-analyses"].workspace_scoped is False


def test_binary_record_asset():
    a = BinaryAnalysisAdapter()
    res = {"format": "PE", "binary_info": {"architecture": "x64", "file_size": 1658000}}
    rec = a._binary_record(_row(res))
    assert isinstance(rec, Record)
    assert len(rec.assets) == 1
    asset = rec.assets[0]
    assert asset.asset_type == "binary_artifact"
    assert asset.canonical_key == "sha256:abcdef0123"       # lower-cased
    assert asset.display_name == "7z2606-x64.exe"           # basename, backslashes handled
    assert asset.attributes["format"] == "PE"
    assert asset.attributes["architecture"] == "x64"
    assert ("sha256", "abcdef0123") in asset.identifiers
    assert ("analysis_id", "an-1") in asset.identifiers


def test_findings_mapping_and_suppressed_skipped():
    a = BinaryAnalysisAdapter()
    res = {
        "format": "PE",
        "vulnerabilities": [
            {"type": "no_dep", "address": 0x401000, "severity": "high", "confidence_tier": "confirmed",
             "description": "DEP disabled", "cwe": "CWE-119"},
            {"type": "weak_aslr", "severity": "medium", "confidence_tier": "needs_review"},
            {"type": "keyword_noise", "confidence_tier": "suppressed"},
            {"severity": "low"},                               # no type -> skipped
        ],
    }
    rec = a._binary_record(_row(res))
    titles = {f.title for f in rec.findings}
    assert any(t.startswith("no_dep") for t in titles)
    assert "weak_aslr" in titles
    assert not any("keyword_noise" in t for t in titles)       # suppressed dropped
    assert len(rec.findings) == 2
    confirmed = next(f for f in rec.findings if f.title.startswith("no_dep"))
    assert confirmed.verification == "confirmed"
    assert confirmed.confidence == "high"
    assert confirmed.asset.type == "binary_artifact"
    assert ("CWE", "CWE-119") in confirmed.refs or any(x[0] == "CWE" for x in confirmed.refs)
    nr = next(f for f in rec.findings if f.title == "weak_aslr")
    assert nr.verification == "unverified" and nr.confidence == "low"


def test_no_file_hash_is_record_error_via_read():
    """A row with no hash cannot be keyed; _binary_record raises, read() yields a RecordError."""
    a = BinaryAnalysisAdapter()
    with pytest.raises(ValueError):
        a._binary_record(_row({"format": "PE"}, file_hash=""))


@pytest.mark.asyncio
async def test_read_yields_records_and_errors():
    class FakeDB:
        async def fetchall(self, sql, params):
            return [
                _row({"format": "PE", "vulnerabilities": []}, file_hash="AA11"),
                _row({"format": "PE"}, file_hash=""),           # -> RecordError
            ]

    a = BinaryAnalysisAdapter()
    out = []
    async for item in a.read(FakeDB(), "ws-1", {"assign_unscoped": True, "_tenancy_checked": True}):
        out.append(item)
    assert len(out) == 2
    assert isinstance(out[0], Record) and out[0].assets[0].canonical_key == "sha256:aa11"
    assert isinstance(out[1], RecordError)
