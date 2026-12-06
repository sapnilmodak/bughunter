"""Unit tests for compliance packs and Semgrep/AFL availability gates."""

from __future__ import annotations

from siorf.reporting.compliance_packs import (
    annotate_findings,
    list_compliance_packs,
    map_finding_to_controls,
)
from siorf.sast.semgrep_adapter import run_semgrep_scan, semgrep_available
from siorf.binary_analysis.fuzzer.afl_bridge import afl_available, minify_crash, run_campaign


def test_list_compliance_packs():
    packs = list_compliance_packs()
    ids = {p["id"] for p in packs}
    assert "owasp-asvs" in ids
    assert "pci-dss" in ids
    assert "soc2" in ids
    # Packs return real control language, not empty stubs.
    assert all(p.get("control_count", 0) > 0 for p in packs)


def test_map_finding_to_injection_controls():
    finding = {"title": "Reflected XSS", "category": "xss", "severity": "high"}
    mapped = map_finding_to_controls(finding, pack_ids=["owasp-asvs", "pci-dss"])
    assert mapped
    assert any(m["control_id"] in {"V5.3.4", "V5.2.1", "6.2.4"} for m in mapped)


def test_annotate_findings_attaches_mappings():
    out = annotate_findings([{"title": "AWS key", "category": "secret", "severity": "critical"}])
    assert out[0]["compliance_mappings"]


def test_semgrep_unavailable_is_explicit(monkeypatch):
    monkeypatch.setattr("siorf.sast.semgrep_adapter.shutil.which", lambda _: None)
    monkeypatch.setattr(
        "siorf.sast.semgrep_adapter.semgrep_available",
        lambda: {"available": False, "reason": "semgrep not found"},
    )
    probe = semgrep_available()
    assert probe["available"] is False
    result = run_semgrep_scan(".")
    assert result["available"] is False
    assert result["findings"] == []


def test_afl_unavailable_is_explicit(monkeypatch):
    monkeypatch.setattr("siorf.binary_analysis.fuzzer.afl_bridge.shutil.which", lambda _: None)
    tools = afl_available()
    assert tools["available"] is False
    result = run_campaign("/bin/true", "/tmp/seeds", "/tmp/out")
    assert result["available"] is False
    assert "crashes" in result
    minify = minify_crash("/bin/true", "/tmp/missing_crash")
    assert minify.get("available") is False or minify.get("error")


def test_attack_proof_normalization():
    from siorf.attack_engine.proof_schema import normalize_attack_proof

    finding = {
        "vulnerability": "xss",
        "endpoint": "https://example.com/search",
        "method": "GET",
        "parameter": "q",
        "payload": "<script>",
        "confidence": 0.9,
        "evidence": {},
    }
    out = normalize_attack_proof(finding)
    proof = out["evidence"]["attack_proof"]
    assert proof["schema_version"] == "attack-proof/v1"
    assert proof["attack"]["endpoint"] == "https://example.com/search"
