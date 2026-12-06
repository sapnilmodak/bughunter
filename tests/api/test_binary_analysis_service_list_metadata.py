from siorf.api.services.binary_analysis_service import BinaryAnalysisService


def test_canonical_analysis_package_name_is_only_exposed_for_android_like_formats():
    apk_results = {
        "format": "apk",
        "profile": "deep",
        "binary_info": {"package_name": "com.example.app"},
    }
    pe_results = {
        "format": "pe",
        "profile": "deep",
        "binary_info": {"package_name": "C:/Windows/not-really-a-package.exe"},
    }

    assert BinaryAnalysisService._canonical_analysis_format(apk_results) == "apk"
    assert BinaryAnalysisService._canonical_analysis_profile(apk_results) == "deep"
    assert BinaryAnalysisService._canonical_analysis_package_name(apk_results) == "com.example.app"

    assert BinaryAnalysisService._canonical_analysis_format(pe_results) == "pe"
    assert BinaryAnalysisService._canonical_analysis_profile(pe_results) == "deep"
    assert BinaryAnalysisService._canonical_analysis_package_name(pe_results) is None
