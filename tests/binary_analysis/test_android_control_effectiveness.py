import struct

from siorf.binary_analysis.parsers.android_control_effectiveness import (
    find_control_flow_correlated_root_checks,
)


def _u(*values):
    return b"".join(struct.pack("<H", v) for v in values)


def _const_string(reg, string_idx):
    return _u((reg << 8) | 0x1A, string_idx)


def _build_dex(insns):
    code_item = struct.pack("<HHHH", 2, 1, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", len(insns) // 2) + insns
    dex_data = b"\x00" * 16 + code_item
    return dex_data, 16


def test_root_string_with_following_branch_is_control_flow_correlated():
    const_str = _const_string(0, 0)  # "magisk"
    if_eqz = _u((0 << 8) | 0x38, 0)  # if-eqz v0, +0 (22t-ish shape good enough: format 21t, 2 units)
    ret = _u(0x0E)
    insns = const_str + if_eqz + ret
    dex_data, code_off = _build_dex(insns)

    strings = ["magisk"]
    method_records = [{"owner": "Lcom/example/RootCheck;", "name": "isRooted", "signature": "x"}]
    class_method_table = {"Lcom/example/RootCheck;": [{"method_idx": 0, "code_off": code_off}]}

    findings = find_control_flow_correlated_root_checks(dex_data, strings, class_method_table, method_records)
    assert len(findings) == 1
    assert findings[0].matched_string == "magisk"
    assert findings[0].has_conditional_branch is True


def test_root_string_with_no_branch_is_flagged_but_not_control_flow_correlated():
    const_str = _const_string(0, 0)
    ret = _u(0x0E)
    insns = const_str + ret  # no if-* instruction anywhere after
    dex_data, code_off = _build_dex(insns)

    strings = ["/system/xbin/su"]
    method_records = [{"owner": "Lcom/example/Logger;", "name": "log", "signature": "x"}]
    class_method_table = {"Lcom/example/Logger;": [{"method_idx": 0, "code_off": code_off}]}

    findings = find_control_flow_correlated_root_checks(dex_data, strings, class_method_table, method_records)
    assert len(findings) == 1
    assert findings[0].has_conditional_branch is False


def test_unrelated_string_is_not_flagged():
    const_str = _const_string(0, 0)
    ret = _u(0x0E)
    insns = const_str + ret
    dex_data, code_off = _build_dex(insns)

    strings = ["hello world"]
    method_records = [{"owner": "Lcom/example/X;", "name": "y", "signature": "x"}]
    class_method_table = {"Lcom/example/X;": [{"method_idx": 0, "code_off": code_off}]}

    assert find_control_flow_correlated_root_checks(dex_data, strings, class_method_table, method_records) == []
