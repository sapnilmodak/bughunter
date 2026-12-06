"""
Orchestration tests for siorf/container/engine.py - ties real parsing +
linting together end-to-end for the dockerfile and k8s_manifest scan modes,
verifying the final serialized findings-list shape (rule_id/severity sort
order, counts_by_severity, summary, risk_score/risk_band).
"""

import pytest

from siorf.container.engine import ContainerScanEngine


@pytest.mark.asyncio
async def test_scan_dockerfile_end_to_end_produces_expected_shape():
    dockerfile = (
        b"FROM debian:latest\n"
        b"ADD app.tar.gz /app/\n"
        b"RUN curl -sSL https://get.example.com | bash\n"
        b"ENV API_KEY=sk_liv\x65_1234567890abcdef\n"
        b"USER root\n"
    )
    engine = ContainerScanEngine()
    result = await engine.scan_dockerfile(dockerfile)

    assert result["scan_mode"] == "dockerfile"
    assert result["dockerfile_findings"], "expected at least one finding"
    rule_ids = {f["rule_id"] for f in result["dockerfile_findings"]}
    assert "unpinned_base_image" in rule_ids
    assert "add_instead_of_copy" in rule_ids
    assert "pipe_to_shell" in rule_ids
    assert "possible_hardcoded_secret" in rule_ids
    assert "user_root" in rule_ids

    # findings are sorted by severity, descending (critical first)
    severities = [f["severity"] for f in result["dockerfile_findings"]]
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranks = [severity_rank[s] for s in severities]
    assert ranks == sorted(ranks, reverse=True)
    assert severities[0] == "critical"  # possible_hardcoded_secret

    assert result["counts_by_severity"]["critical"] == 1
    assert "finding(s)" in result["summary"]
    assert 0 <= result["risk_score"] <= 100
    assert result["risk_band"] in (
        "clean", "minor concerns", "notable concerns", "significant concerns"
    )
    # image/k8s fields present but empty for this mode
    assert result["image_findings"] == []
    assert result["k8s_findings"] == []


@pytest.mark.asyncio
async def test_scan_dockerfile_clean_input_yields_clean_band_and_no_findings():
    dockerfile = (
        b"FROM debian:12.5@sha256:" + b"c" * 64 + b"\n"
        b"RUN apt-get install --no-install-recommends -y curl "
        b"&& rm -rf /var/lib/apt/lists/*\n"
        b"COPY app.py /app/app.py\n"
        b"HEALTHCHECK CMD curl -f http://localhost/ || exit 1\n"
        b"EXPOSE 8080\n"
        b"USER appuser\n"
    )
    engine = ContainerScanEngine()
    result = await engine.scan_dockerfile(dockerfile)

    assert result["dockerfile_findings"] == []
    assert result["counts_by_severity"] == {}
    assert result["risk_score"] == 100
    assert result["risk_band"] == "clean"
    assert "No Dockerfile lint findings" in result["summary"]


@pytest.mark.asyncio
async def test_scan_dockerfile_rejects_empty_upload():
    engine = ContainerScanEngine()
    with pytest.raises(ValueError, match="Empty Dockerfile"):
        await engine.scan_dockerfile(b"")


@pytest.mark.asyncio
async def test_scan_dockerfile_rejects_oversized_upload():
    engine = ContainerScanEngine(config={"max_dockerfile_size_bytes": 10})
    with pytest.raises(ValueError, match="exceeds max size"):
        await engine.scan_dockerfile(b"FROM debian:12\nUSER appuser\n")


@pytest.mark.asyncio
async def test_scan_dockerfile_reports_progress_stages():
    stages = []

    def progress_cb(stage, pct):
        stages.append((stage, pct))

    engine = ContainerScanEngine()
    await engine.scan_dockerfile(b"FROM debian:12\nUSER appuser\n", progress_callback=progress_cb)

    stage_names = [s for s, _ in stages]
    assert stage_names == ["validating", "linting", "aggregating", "complete"]


@pytest.mark.asyncio
async def test_scan_dockerfile_progress_callback_exceptions_are_swallowed():
    def bad_cb(stage, pct):
        raise RuntimeError("boom")

    engine = ContainerScanEngine()
    # Must not raise even though the callback always throws.
    result = await engine.scan_dockerfile(b"FROM debian:12\nUSER appuser\n", progress_callback=bad_cb)
    assert result["scan_mode"] == "dockerfile"


@pytest.mark.asyncio
async def test_scan_k8s_manifest_end_to_end_produces_expected_shape():
    manifest = b"""
kind: Pod
metadata:
  name: bad-pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
"""
    engine = ContainerScanEngine()
    result = await engine.scan_k8s_manifest(manifest)

    assert result["scan_mode"] == "k8s_manifest"
    assert result["documents_parsed"] == 1
    rule_ids = {f["rule_id"] for f in result["k8s_findings"]}
    assert "host_network" in rule_ids
    assert "privileged_container" in rule_ids
    assert "unpinned_image_tag" in rule_ids

    severities = [f["severity"] for f in result["k8s_findings"]]
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranks = [severity_rank[s] for s in severities]
    assert ranks == sorted(ranks, reverse=True)
    assert severities[0] == "critical"  # privileged_container

    for f in result["k8s_findings"]:
        assert f["resource_kind"] == "Pod"
        assert f["resource_name"] == "bad-pod"
        assert f["document_index"] == 0

    assert 0 <= result["risk_score"] <= 100
    assert result["dockerfile_findings"] == []
    assert result["image_findings"] == []


@pytest.mark.asyncio
async def test_scan_k8s_manifest_clean_input_yields_clean_result():
    manifest = b"""
kind: Pod
metadata:
  name: good-pod
spec:
  automountServiceAccountToken: false
  containers:
    - name: app
      image: myregistry.example.com/app:1.2.3
      securityContext:
        runAsNonRoot: true
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
      resources:
        limits: {cpu: "500m"}
        requests: {cpu: "100m"}
"""
    engine = ContainerScanEngine()
    result = await engine.scan_k8s_manifest(manifest)

    assert result["k8s_findings"] == []
    assert result["documents_parsed"] == 1
    assert result["risk_score"] == 100
    assert result["risk_band"] == "clean"
    assert "no misconfigurations found" in result["summary"]


@pytest.mark.asyncio
async def test_scan_k8s_manifest_rejects_empty_upload():
    engine = ContainerScanEngine()
    with pytest.raises(ValueError, match="Empty K8s manifest"):
        await engine.scan_k8s_manifest(b"")


@pytest.mark.asyncio
async def test_scan_k8s_manifest_rejects_oversized_upload():
    engine = ContainerScanEngine(config={"max_k8s_manifest_size_bytes": 10})
    with pytest.raises(ValueError, match="exceeds max size"):
        await engine.scan_k8s_manifest(b"kind: Pod\nmetadata:\n  name: p1\n")


@pytest.mark.asyncio
async def test_scan_k8s_manifest_invalid_yaml_propagates_value_error():
    engine = ContainerScanEngine()
    with pytest.raises(ValueError, match="Invalid YAML"):
        await engine.scan_k8s_manifest(b"kind: [unclosed")


@pytest.mark.asyncio
async def test_scan_k8s_manifest_multi_document_counts_documents_correctly():
    manifest = b"""
kind: Pod
metadata:
  name: pod-a
spec:
  containers:
    - name: app
      image: nginx:1.25
---
kind: Pod
metadata:
  name: pod-b
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:1.25
"""
    engine = ContainerScanEngine()
    result = await engine.scan_k8s_manifest(manifest)
    assert result["documents_parsed"] == 2
    host_network_findings = [f for f in result["k8s_findings"] if f["rule_id"] == "host_network"]
    assert len(host_network_findings) == 1
    assert host_network_findings[0]["resource_name"] == "pod-b"
    assert host_network_findings[0]["document_index"] == 1
