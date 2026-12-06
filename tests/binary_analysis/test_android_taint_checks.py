"""Tests for android_taint_checks.py (GAP-08): scoped intra-method
source-to-sink evidence (Intent/Bundle/Uri -> WebView/Runtime/ProcessBuilder/
Class.forName).
"""
import struct

from siorf.binary_analysis.parsers.android_taint_checks import find_source_to_sink


def _u(*values):
    return b"".join(struct.pack("<H", v) for v in values)


def _invoke35c(method_idx, regs):
    a = len(regs)
    g = regs[4] if a == 5 else 0
    unit0 = ((a << 4) | g) << 8 | 0x6E
    padded = (regs + [0, 0, 0, 0])[:4]
    c, d, e, f = padded
    unit2 = (f << 12) | (e << 8) | (d << 4) | c
    return _u(unit0, method_idx, unit2)


def _move_result_object(reg):
    return _u((reg << 8) | 0x0C)


def _build_dex(insns):
    code_item = struct.pack("<HHHH", 4, 1, 0, 0) + struct.pack("<I", 0) + struct.pack("<I", len(insns) // 2) + insns
    dex_data = b"\x00" * 16 + code_item
    return dex_data, 16


def test_intent_extra_to_webview_loadurl_is_detected():
    source_call = _invoke35c(1, [0])       # invoke-virtual {v0}, getStringExtra@1
    move_result = _move_result_object(1)    # move-result-object v1
    sink_call = _invoke35c(2, [2, 1])       # invoke-virtual {v2, v1}, loadUrl@2
    ret = _u(0x0E)
    insns = source_call + move_result + sink_call + ret
    dex_data, code_off = _build_dex(insns)

    method_records = [
        {"owner": "Lcom/example/MainActivity;", "name": "onCreate", "signature": "Lcom/example/MainActivity;->onCreate()V"},
        {"owner": "Landroid/content/Intent;", "name": "getStringExtra", "signature": "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"},
        {"owner": "Landroid/webkit/WebView;", "name": "loadUrl", "signature": "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"},
    ]
    class_method_table = {
        "Lcom/example/MainActivity;": [{"method_idx": 0, "code_off": code_off}],
    }
    findings = find_source_to_sink(dex_data, method_records, class_method_table)
    assert len(findings) == 1
    f = findings[0]
    assert "getStringExtra" in f.source_signature
    assert "loadUrl" in f.sink_signature
    assert f.source_offset_units < f.sink_offset_units


def test_untainted_sink_call_is_not_flagged():
    # loadUrl called with a literal/unrelated register, no source call anywhere.
    sink_call = _invoke35c(1, [2, 3])
    ret = _u(0x0E)
    insns = sink_call + ret
    dex_data, code_off = _build_dex(insns)
    method_records = [
        {"owner": "Lcom/example/MainActivity;", "name": "onCreate", "signature": "x"},
        {"owner": "Landroid/webkit/WebView;", "name": "loadUrl", "signature": "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"},
    ]
    class_method_table = {"Lcom/example/MainActivity;": [{"method_idx": 0, "code_off": code_off}]}
    assert find_source_to_sink(dex_data, method_records, class_method_table) == []


def test_taint_propagates_through_move_object():
    source_call = _invoke35c(1, [0])
    move_result = _move_result_object(1)
    # move-object v3, v1  (12x: op|A(dest,bits8-11)|B(src,bits12-15))
    move_copy = _u((1 << 12 | 3 << 8) | 0x07)
    sink_call = _invoke35c(2, [2, 3])
    ret = _u(0x0E)
    insns = source_call + move_result + move_copy + sink_call + ret
    dex_data, code_off = _build_dex(insns)
    method_records = [
        {"owner": "Lcom/example/MainActivity;", "name": "onCreate", "signature": "x"},
        {"owner": "Landroid/content/Intent;", "name": "getStringExtra", "signature": "Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;"},
        {"owner": "Landroid/webkit/WebView;", "name": "loadUrl", "signature": "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V"},
    ]
    class_method_table = {"Lcom/example/MainActivity;": [{"method_idx": 0, "code_off": code_off}]}
    findings = find_source_to_sink(dex_data, method_records, class_method_table)
    assert len(findings) == 1


def test_runtime_exec_sink_is_detected():
    source_call = _invoke35c(1, [0])   # Bundle.getString
    move_result = _move_result_object(1)
    sink_call = _invoke35c(2, [1])     # Runtime.exec
    ret = _u(0x0E)
    insns = source_call + move_result + sink_call + ret
    dex_data, code_off = _build_dex(insns)
    method_records = [
        {"owner": "Lcom/example/Worker;", "name": "run", "signature": "x"},
        {"owner": "Landroid/os/Bundle;", "name": "getString", "signature": "Landroid/os/Bundle;->getString(Ljava/lang/String;)Ljava/lang/String;"},
        {"owner": "Ljava/lang/Runtime;", "name": "exec", "signature": "Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;"},
    ]
    class_method_table = {"Lcom/example/Worker;": [{"method_idx": 0, "code_off": code_off}]}
    findings = find_source_to_sink(dex_data, method_records, class_method_table)
    assert len(findings) == 1
    assert "exec" in findings[0].sink_signature
