"""Compatibility tests for legacy binary-analysis result payload shapes."""

from siorf.api.routers.binary_analysis import _normalized_static_results


def test_normalized_static_results_recovers_top_level_legacy_lists():
    results = {
        "format": "pe",
        "architecture": "x64",
        "instructions": [{"address": 0x401000, "mnemonic": "RET", "operands": [], "bytes": "c3", "length": 1}],
        "functions": [{"address": 0x401000, "name": "sub_401000", "size": 1}],
    }

    static_results = _normalized_static_results(results)

    assert len(static_results["instructions"]) == 1
    assert static_results["instructions"][0]["address"] == 0x401000
    assert len(static_results["functions"]) == 1
    assert static_results["functions"][0]["address"] == 0x401000


def test_normalized_static_results_prefers_current_shape_but_backfills_missing_fields():
    results = {
        "static_analysis": {
            "cfg": {"nodes": [], "edges": []},
        },
        "disassembly": {
            "instructions": [{"address": 0x1000, "mnemonic": "NOP", "operands": [], "bytes": "90", "length": 1}],
        },
        "static_results": {
            "functions": [{"address": 0x1000, "name": "sub_1000", "size": 1}],
        },
    }

    static_results = _normalized_static_results(results)

    assert static_results["cfg"] == {"nodes": [], "edges": []}
    assert len(static_results["instructions"]) == 1
    assert len(static_results["functions"]) == 1
