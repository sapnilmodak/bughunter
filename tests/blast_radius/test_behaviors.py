"""Unit tests for siorf.blast_radius.behaviors.extract_behaviors against realistic
AnalysisResult-shaped fixtures (no DB, no service -- a pure function)."""
from siorf.blast_radius.behaviors import extract_behaviors


def test_sandbox_replay_crash_maps_to_crash_dos():
    """A crash_triage.crash_finding()-shaped sandbox-replay finding (heap corruption) lands in
    results['sandbox_dynamic']['crashes'] exactly as siorf.binary_analysis.findings.recover_vulnerabilities
    expects (confidence_tier set -> included directly)."""
    crash_finding = {
        "type": "reproducible_crash",
        "address": 0,
        "severity": "high",
        "description": (
            "Heap memory corruption: a 48-byte input (stdin) makes the program stop with "
            "SIGABRT in parse_header (parser.c:88)"
        ),
        "confidence_tier": "confirmed",
        "verification": "sandbox_replay",
        "recommendation": "Reproduce with the attached input under a debugger or ASan build.",
        "evidence": {
            "source": "sandbox_replay",
            "cwe": "CWE-787",
            "signal": "SIGABRT",
            "crash_kind": "heap_corruption",
            "detail": "allocator integrity check failed: malloc(): corrupted",
            "stack_hash": "deadbeefcafebabe",
            "frames": [{"index": "0", "address": "", "function": "parse_header", "location": "parser.c:88"}],
            "replays": 2,
            "replays_crashed": 2,
            "replays_identical": True,
            "input_mode": "stdin",
            "input_size": 48,
            "input_b64": "",
            "input_sha256": "x" * 64,
        },
    }
    result = {"sandbox_dynamic": {"status": "ok", "crashes": [crash_finding]}}

    behaviors = extract_behaviors(result)

    assert len(behaviors) == 1
    b = behaviors[0]
    assert b["kind"] == "crash_dos"
    assert b["mitre_technique"] == "T1499"
    assert b["severity"] == "high"
    assert b["source"] == "sandbox_replay"


def test_dynamic_emulation_connect_marker_maps_to_network_connect():
    """A dynamic-emulation finding whose evidence shows an observed socket()/connect() call
    sequence maps to network_connect (T1071), not any other kind."""
    finding = {
        "type": "dynamic_syscall_trace",
        "severity": "medium",
        "description": "Dynamic emulation trace observed the sample calling socket()/connect() during execution",
        "confidence_tier": "needs_review",
        "evidence": {
            "source": "dynamic_emulation",
            "syscalls_observed": ["socket", "connect", "send"],
        },
    }
    result = {"static_analysis": {"vulnerabilities": [finding]}}

    behaviors = extract_behaviors(result)

    assert len(behaviors) == 1
    b = behaviors[0]
    assert b["kind"] == "network_connect"
    assert b["mitre_technique"] == "T1071"
    assert b["severity"] == "medium"
    assert b["source"] == "dynamic_emulation"


def test_benign_finding_yields_no_behaviors():
    """A suppressed-tier, ordinary-runtime-API finding (memcpy) must NOT be fabricated into a
    behavior. Empty is the correct, honest result for a benign/undetermined sample."""
    finding = {
        "type": "memory_copy_api",
        "severity": "info",
        "description": "Uses memcpy()",
        "confidence_tier": "suppressed",
        "evidence": {"source": "import_table"},
    }
    result = {"static_analysis": {"vulnerabilities": [finding]}}

    assert extract_behaviors(result) == []


def test_missing_or_empty_result_is_safe():
    assert extract_behaviors(None) == []
    assert extract_behaviors({}) == []
    assert extract_behaviors({"static_analysis": {}}) == []
