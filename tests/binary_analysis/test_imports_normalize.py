"""Tests for BinaryAnalysisService.normalize_imports_for_api."""

from siorf.api.services.binary_analysis_service import BinaryAnalysisService


def test_normalize_pe_flatten_dll_and_functions():
    raw = [
        {
            "DLL": "kernel32.dll",
            "Functions": [
                {"Name": "VirtualAlloc", "Ordinal": None, "RVA": 4096},
                {"Name": None, "Ordinal": 42, "RVA": 4104},
            ],
        }
    ]
    out = BinaryAnalysisService.normalize_imports_for_api(raw, None)
    names_libs = {(r.get("name"), r.get("library")) for r in out}
    assert ("VirtualAlloc", "kernel32.dll") in names_libs
    assert ("ordinal_42", "kernel32.dll") in names_libs


def test_normalize_mach_o_metadata_names():
    meta = {"imports": [{"name": "_fopen", "type": 1, "value": 0}]}
    out = BinaryAnalysisService.normalize_imports_for_api([], meta)
    assert len(out) == 1
    assert out[0]["name"] == "_fopen"
    assert out[0]["function"] == "_fopen"


def test_normalize_already_flat():
    raw = [{"function": "malloc", "library": "libc.so.6"}]
    out = BinaryAnalysisService.normalize_imports_for_api(raw, None)
    assert out[0]["name"] == "malloc"
    assert out[0]["library"] == "libc.so.6"


def test_merge_max_file_size_into_results():
    results = {"file_size": 0, "binary_info": {"file_size": 0}}
    BinaryAnalysisService.merge_max_file_size_into_results(results, 1024)
    assert results["file_size"] == 1024
    assert results["binary_info"]["file_size"] == 1024


def test_merge_max_file_size_preserves_larger():
    results = {"file_size": 2048, "binary_info": {"file_size": 2048}}
    BinaryAnalysisService.merge_max_file_size_into_results(results, 100)
    assert results["file_size"] == 2048
