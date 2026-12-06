"""Consistency tests for binary-analysis router canonical metadata readers."""

from siorf.api.routers.binary_analysis import (
    _analysis_statistics_payload,
    _canonicalize_vulnerability_for_exploit,
    _canonical_exports,
    _canonical_rop_gadgets,
    _canonical_sections,
    _canonical_strings,
)


def test_canonical_sections_prefer_binary_info():
    results = {
        "binary_info": {
            "sections": [{"Name": ".text", "SizeOfRawData": 512}],
        },
        "static_analysis": {
            "sections": [{"Name": "legacy"}],
        },
    }

    out = _canonical_sections(results)
    assert len(out) == 1
    assert out[0]["Name"] == ".text"
    assert out[0]["name"] == ".text"
    assert out[0]["size"] == 512


def test_canonical_sections_fill_size_from_virtual_size():
    results = {
        "binary_info": {
            "sections": [{"Name": "CODE", "VirtualSize": 4096, "SizeOfRawData": 0}],
        },
    }

    out = _canonical_sections(results)
    assert len(out) == 1
    assert out[0]["name"] == "CODE"
    assert out[0]["size"] == 4096


def test_canonical_exports_falls_back_to_metadata_then_static():
    meta_results = {
        "binary_info": {
            "metadata": {
                "exports": [{"Name": "ExportedA"}],
            }
        }
    }
    assert _canonical_exports(meta_results)[0]["Name"] == "ExportedA"

    static_results = {
        "static_analysis": {
            "exports": [{"Name": "LegacyExport"}],
        }
    }
    assert _canonical_exports(static_results)[0]["Name"] == "LegacyExport"


def test_canonical_strings_merge_static_and_parser_samples():
    results = {
        "static_analysis": {
            "strings": [{"value": "alpha"}],
        },
        "binary_info": {
            "extracted_strings": ["beta"],
            "metadata": {
                "string_samples": ["gamma"],
            },
        },
    }

    out = _canonical_strings(results)
    assert {"value": "alpha"} in out
    assert "beta" in out
    assert "gamma" in out


def test_statistics_payload_uses_recovered_and_canonical_sources():
    results = {
        "static_analysis": {
            "functions": [{"address": 4096, "name": "sub_1000"}],
            "instructions": [
                {
                    "address": 4096,
                    "bytes": "",
                    "mnemonic": "rep",
                    "operands": [],
                    "length": 1,
                    "prefixes": [],
                },
                {
                    "address": 4097,
                    "bytes": "",
                    "mnemonic": "mov",
                    "operands": ["[rsp]", "rax"],
                    "length": 1,
                    "prefixes": [],
                },
            ],
            "analysis_mode": "full",
            "instruction_heuristics_trusted": True,
            "rop_gadgets": [{"address": 8192}],
        },
        "binary_info": {
            "sections": [{"Name": ".text", "Permissions": ["READ", "EXECUTE"]}],
            "metadata": {"string_samples": ["delta"]},
            "base_address": 0,
        },
        "dynamic_analysis": {
            "trace": [{"address": 1}],
            "memory": {"regions": [{"address": 4096, "size": 4096}]},
        },
    }

    payload = _analysis_statistics_payload(results)
    assert payload["static_analysis"]["functions_count"] == 1
    assert payload["static_analysis"]["instructions_count"] == 2
    assert payload["static_analysis"]["rop_gadgets_count"] == 1
    assert payload["static_analysis"]["strings_count"] == 1
    # A `rep movs` stack copy is a hidden signal, not a counted vulnerability.
    assert payload["static_analysis"]["vulnerabilities_count"] == 0
    assert payload["static_analysis"]["suppressed_count"] >= 1
    assert payload["dynamic_analysis"]["trace_length"] == 1
    assert payload["dynamic_analysis"]["memory_regions"] == 1


def test_canonical_rop_gadgets_uses_normalized_static_bucket():
    results = {
        "static_results": {
            "rop_gadgets": [{"address": 12288}],
        }
    }

    out = _canonical_rop_gadgets(results)
    assert len(out) == 1
    assert out[0]["address"] == 12288


def test_canonicalize_vulnerability_for_exploit_maps_dangerous_function_call():
    results = {
        "binary_info": {
            "architecture": "amd64",
            "format": "pe",
        }
    }
    vulnerability = {
        "type": "dangerous_function_call",
        "address": 4096,
        "severity": "high",
        "description": "Call to dangerous function: strcpy",
        "evidence": {"function": "strcpy"},
    }

    out = _canonicalize_vulnerability_for_exploit(vulnerability, results)
    assert out["type"] == "buffer_overflow"
    assert out["evidence"]["architecture"] == "x64"
    assert out["evidence"]["platform"] == "windows"
    assert out["evidence"]["offset"] == 0


def test_canonicalize_vulnerability_for_exploit_rejects_unsupported_type():
    results = {"binary_info": {"architecture": "x64", "format": "elf"}}
    vulnerability = {
        "type": "command_injection",
        "address": 0,
        "severity": "critical",
        "description": "system() reachable",
        "evidence": {"function": "system"},
    }

    try:
        _canonicalize_vulnerability_for_exploit(vulnerability, results)
    except ValueError as exc:
        assert "supported for" in str(exc)
    else:
        raise AssertionError("Expected unsupported exploit type to raise ValueError")
