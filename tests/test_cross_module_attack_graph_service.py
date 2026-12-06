"""
Integration tests for siorf.api.services.cross_module_attack_graph_service -
seeds real network_discovery_scans and scanner_module_runs rows in an
in-memory SQLite DB, then verifies the service correlates them by target,
normalizes their findings, and produces a graph with the cross-domain
chains matched.
"""
import json
import time

import pytest
import pytest_asyncio

from siorf.api.services.cross_module_attack_graph_service import (
    build_cross_module_attack_graph,
    normalize_network_discovery_findings,
    normalize_scanner_module_findings,
)
from siorf.api.services.network_discovery_service import NetworkDiscoveryService
from siorf.api.services.scanner_modules_service import ScannerModulesService
from siorf.storage.database import Database


@pytest_asyncio.fixture
async def db():
    database = Database(db_path=":memory:")
    await database.connect()
    yield database
    await database.close()


# --- pure normalizers -------------------------------------------------------

def test_normalize_network_discovery_findings_builds_open_port_entries():
    results = {
        "hosts": [
            {"ip": "10.0.1.1", "ports": [
                {"port": 80, "protocol": "tcp", "service_guess": "http", "banner": ""},
                {"port": 22, "protocol": "tcp", "service_guess": "ssh", "banner": "SSH-2.0-OpenSSH"},
            ]},
        ],
    }

    findings = normalize_network_discovery_findings(results)

    assert len(findings) == 2
    assert all(f["source_scan_type"] == "network_discovery" for f in findings)
    ssh_finding = next(f for f in findings if "22" in f["vulnerability"])
    assert ssh_finding["severity"] == "low"  # 22 is in the sensitive-ports set
    assert "SSH-2.0-OpenSSH" in ssh_finding["description"]


def test_normalize_scanner_module_findings_extracts_endpoint_and_source_type():
    findings = [
        {"id": "network-device-posture-x", "title": "Default creds accepted", "severity": "critical",
         "description": "...", "evidence": {"target_host": "10.0.1.1"}},
    ]

    normalized = normalize_scanner_module_findings("network-device-posture", findings)

    assert normalized[0]["source_scan_type"] == "network_device_posture"
    assert normalized[0]["endpoint"] == "10.0.1.1"
    assert normalized[0]["severity"] == "critical"


# --- integration: real DB, correlated by target -----------------------------

@pytest.mark.asyncio
async def test_build_cross_module_attack_graph_correlates_by_target(db):
    target = "10.0.1.0/24"

    nd_service = NetworkDiscoveryService(db)
    await nd_service.save_scan(
        scan_id="nd-1", target=target, status="completed",
        results={"hosts": [{"ip": "10.0.1.1", "ports": [
            {"port": 80, "protocol": "tcp", "service_guess": "http", "banner": ""},
        ]}]},
    )

    sm_service = ScannerModulesService(db)
    await sm_service.save_run(
        run_id="sm-1", module_id="network-device-posture", target=target,
        config={}, status="completed",
        results={"findings": [
            {"id": "network-device-posture-snmp-default-community-public",
             "title": "SNMP responds to the default 'public' community string",
             "severity": "high", "description": "default community",
             "evidence": {"target_host": "10.0.1.1"}},
        ]},
    )

    graph = await build_cross_module_attack_graph(target, db=db)

    assert graph["target"] == target
    source_types = {s["source_scan_type"] for s in graph["sources"]}
    assert source_types == {"network_discovery", "network_device_posture"}
    assert len(graph["nodes"]) == 2
    matched_ids = {c["id"] for c in graph["suggested_chains"]}
    assert "open_device_port_to_default_credentials" in matched_ids


@pytest.mark.asyncio
async def test_build_cross_module_attack_graph_only_uses_completed_runs(db):
    target = "10.0.1.0/24"
    sm_service = ScannerModulesService(db)
    await sm_service.save_run(
        run_id="sm-running", module_id="network-device-posture", target=target,
        config={}, status="running", results={},
    )

    graph = await build_cross_module_attack_graph(target, db=db)

    assert graph["sources"] == []
    assert graph["nodes"] == []


@pytest.mark.asyncio
async def test_build_cross_module_attack_graph_empty_when_nothing_scanned(db):
    graph = await build_cross_module_attack_graph("192.168.99.0/24", db=db)

    assert graph["sources"] == []
    assert graph["nodes"] == []
    assert graph["suggested_chains"] == []


@pytest.mark.asyncio
async def test_build_cross_module_attack_graph_only_correlates_matching_target(db):
    nd_service = NetworkDiscoveryService(db)
    await nd_service.save_scan(
        scan_id="nd-other", target="192.168.5.0/24", status="completed",
        results={"hosts": [{"ip": "192.168.5.1", "ports": []}]},
    )

    graph = await build_cross_module_attack_graph("10.0.1.0/24", db=db)

    assert graph["sources"] == []
