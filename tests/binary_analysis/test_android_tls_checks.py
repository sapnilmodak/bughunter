"""Tests for android_tls_checks.py (GAP-11): real bytecode evidence for a
TrustManager/HostnameVerifier that validates nothing.
"""
import struct

from siorf.binary_analysis.parsers.android_tls_checks import (
    _count_instructions_and_invokes,
    find_trivial_trust_validators,
)


def _u(*values):
    return b"".join(struct.pack("<H", v) for v in values)


def test_empty_body_counts_as_trivial_no_invoke():
    # return-void only
    insns = _u(0x0E)
    count, has_invoke, has_true_return = _count_instructions_and_invokes(insns)
    assert count == 1
    assert has_invoke is False


def test_const_true_then_return_is_detected_as_unconditional_true():
    # const/4 v0, #1 ; return v0
    unit0 = (1 << 12 | 0 << 8) | 0x12  # dest v0, literal 1
    const_true = _u(unit0)
    ret = _u((0 << 8) | 0x0F)  # return v0
    insns = const_true + ret
    count, has_invoke, has_true_return = _count_instructions_and_invokes(insns)
    assert count == 2
    assert has_invoke is False
    assert has_true_return is True


def test_body_with_a_real_invoke_is_not_trivial():
    # invoke-static {}, someMethod@5 ; return-void
    a, g, method_idx = 0, 0, 5
    unit0 = ((a << 4) | g) << 8 | 0x71  # invoke-static
    unit2 = 0
    invoke = _u(unit0, method_idx, unit2)
    ret = _u(0x0E)
    insns = invoke + ret
    count, has_invoke, _ = _count_instructions_and_invokes(insns)
    assert has_invoke is True


def test_find_trivial_trust_validators_flags_empty_checkservertrusted():
    # Build a minimal code_item for a trivial checkServerTrusted(): just return-void.
    insns = _u(0x0E)
    code_item = struct.pack("<HHHH", 2, 2, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", len(insns) // 2) + insns
    dex_data = b"\x00" * 16 + code_item  # pad so code_off=16 is valid
    code_off = 16

    method_records = [
        {"owner": "Lcom/example/TrustAll;", "name": "checkServerTrusted",
         "prototype": "([Ljava/security/cert/X509Certificate;,Ljava/lang/String;)V",
         "signature": "Lcom/example/TrustAll;->checkServerTrusted(...)V"},
    ]
    class_method_table = {
        "Lcom/example/TrustAll;": [{"method_idx": 0, "code_off": code_off, "kind": "virtual"}],
    }
    findings = find_trivial_trust_validators(dex_data, method_records, class_method_table)
    assert len(findings) == 1
    assert findings[0].class_name == "Lcom/example/TrustAll;"
    assert findings[0].method_name == "checkServerTrusted"
    assert findings[0].has_any_invoke is False


def test_find_trivial_trust_validators_does_not_flag_real_validation():
    # checkServerTrusted that calls a delegate validator - must NOT be flagged.
    a, g, method_idx_called = 0, 0, 9
    unit0 = ((a << 4) | g) << 8 | 0x71
    invoke = _u(unit0, method_idx_called, 0)
    ret = _u(0x0E)
    insns = invoke + ret
    code_item = struct.pack("<HHHH", 2, 2, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", len(insns) // 2) + insns
    dex_data = b"\x00" * 16 + code_item
    code_off = 16

    method_records = [
        {"owner": "Lcom/example/RealValidator;", "name": "checkServerTrusted",
         "prototype": "(...)V", "signature": "Lcom/example/RealValidator;->checkServerTrusted(...)V"},
    ]
    class_method_table = {
        "Lcom/example/RealValidator;": [{"method_idx": 0, "code_off": code_off, "kind": "virtual"}],
    }
    findings = find_trivial_trust_validators(dex_data, method_records, class_method_table)
    assert findings == []


def test_verify_method_requires_hostnameverifier_hint_in_class_name():
    insns = _u(0x0E)
    code_item = struct.pack("<HHHH", 2, 2, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", len(insns) // 2) + insns
    dex_data = b"\x00" * 16 + code_item
    code_off = 16
    method_records = [
        {"owner": "Lcom/example/SomeUnrelatedClass;", "name": "verify",
         "prototype": "(...)Z", "signature": "x"},
    ]
    class_method_table = {
        "Lcom/example/SomeUnrelatedClass;": [{"method_idx": 0, "code_off": code_off, "kind": "virtual"}],
    }
    assert find_trivial_trust_validators(dex_data, method_records, class_method_table) == []

    class_method_table_hv = {
        "Lcom/example/InsecureHostnameVerifier;": [{"method_idx": 0, "code_off": code_off, "kind": "virtual"}],
    }
    method_records_hv = [
        {"owner": "Lcom/example/InsecureHostnameVerifier;", "name": "verify",
         "prototype": "(...)Z", "signature": "x"},
    ]
    findings = find_trivial_trust_validators(dex_data, method_records_hv, class_method_table_hv)
    assert len(findings) == 1
