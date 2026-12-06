"""
Tests for siorf.reporting.compliance_packs.
"""

from siorf.reporting.compliance_packs import (
    get_compliance_pack,
    list_compliance_packs,
    map_finding_to_controls,
    map_findings_to_controls,
)


def test_list_compliance_packs_has_three_frameworks():
    packs = list_compliance_packs()
    ids = {p["id"] for p in packs}
    assert ids == {"owasp-asvs", "pci-dss", "soc2"}
    for pack in packs:
        assert pack["control_count"] > 0
        assert pack["controls"]
        assert pack["controls"][0]["id"]
        assert pack["controls"][0]["language"]


def test_get_compliance_pack():
    assert get_compliance_pack("pci-dss")["name"] == "PCI DSS"
    assert get_compliance_pack("missing") is None


def test_map_finding_sql_injection_to_asvs_and_pci():
    finding = {
        "id": "f1",
        "title": "SQL injection in /api/search",
        "severity": "high",
        "category": "sql_injection",
    }
    mapped = map_finding_to_controls(finding)
    pack_ids = {m["pack_id"] for m in mapped}
    control_ids = {m["control_id"] for m in mapped}
    assert "owasp-asvs" in pack_ids
    assert "pci-dss" in pack_ids
    assert "V5.2.1" in control_ids or "6.5.1" in control_ids
    assert all("control_language" in m for m in mapped)


def test_map_finding_respects_min_severity():
    finding = {
        "id": "f2",
        "title": "Minor info finding",
        "severity": "info",
        "category": "broken_access_control",
    }
    # CC6.1 requires medium+
    mapped = map_finding_to_controls(finding, pack_ids=["soc2"])
    assert all(m["control_id"] != "CC6.1" for m in mapped)


def test_map_findings_batch_rollup():
    findings = [
        {"id": "a", "severity": "critical", "category": "command_injection", "title": "RCE"},
        {"id": "b", "severity": "high", "category": "hardcoded_secret", "title": "AWS key"},
    ]
    result = map_findings_to_controls(findings)
    assert len(result["findings_mapped"]) == 2
    assert result["control_hit_counts"]
