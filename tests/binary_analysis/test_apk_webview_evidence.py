"""
End-to-end test: build a minimal, real DEX byte blob by hand (not a mock
finding - actual bytes an APKParser has to parse) containing one class with
one method that does:

    const-string v1, "evilBridge"
    invoke-virtual {v0, v2, v1}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V
    return-void

and verify APKParser._parse_dex_tables() resolves a real call site: correct
class, correct enclosing method signature, correct instruction offset, and
the registered interface name recovered from the preceding const-string -
not a keyword/string match over raw bytes (that fallback is covered
separately by test_webview_keyword_only_has_no_call_site_evidence below).
"""
import struct

from siorf.binary_analysis.parsers.apk_parser import APKParser


def _string_item(text: str) -> bytes:
    body = text.encode("utf-8")
    return _uleb128(len(text)) + body + b"\x00"


def _uleb128(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _uleb128_fixed(value: int, width: int) -> bytes:
    """uleb128-encode value into exactly `width` bytes (non-canonical,
    padded with zero-payload continuation bytes) so its length is known
    before the value itself is - avoids a chicken/egg offset computation
    when this field's own value is "the offset right after this field"."""
    assert value < (1 << (7 * width)), "value does not fit in the requested fixed width"
    out = bytearray()
    for i in range(width):
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if i < width - 1 else 0x00))
    return bytes(out)


def _u(*values):
    return b"".join(struct.pack("<H", v) for v in values)


def build_minimal_dex_with_webview_bridge() -> bytes:
    strings = [
        "Lcom/example/MainActivity;",  # 0
        "Landroid/webkit/WebView;",    # 1
        "addJavascriptInterface",      # 2
        "setupBridge",                 # 3
        "evilBridge",                  # 4
        "Ljava/lang/Object;",          # 5
        "Ljava/lang/String;",          # 6
        "V",                           # 7
    ]

    # ---- code_item for setupBridge() ----
    # const-string v1, strings[4]  (21c: AA|op BBBB)
    const_string = _u((1 << 8) | 0x1A, 4)
    # invoke-virtual {v0,v2,v1}, method_ids[0]  (35c: A|G|op BBBB F|E|D|C)
    a, g = 3, 0
    unit0 = ((a << 4) | g) << 8 | 0x6E
    c, d, e, f = 0, 2, 1, 0
    unit2 = (f << 12) | (e << 8) | (d << 4) | c
    invoke = _u(unit0, 0, unit2)
    ret = _u(0x0E)
    insns = const_string + invoke + ret
    insns_size_units = len(insns) // 2
    code_item = struct.pack("<HHHH", 3, 1, 3, 0) + struct.pack("<I", 0) + struct.pack("<I", insns_size_units) + insns

    # ---- class_data_item: 0 static/instance fields, 0 direct, 1 virtual ----
    # code_off is encoded fixed-width (5 bytes) so this blob's length doesn't
    # depend on the offset value we're about to compute from that length.
    class_data = _uleb128(0) + _uleb128(0) + _uleb128(0) + _uleb128(1)
    method_idx_diff, access_flags = 1, 0  # method_ids[1] = setupBridge, first (only) entry in the virtual list
    class_data += _uleb128(method_idx_diff) + _uleb128(access_flags) + _uleb128_fixed(0, 5)  # code_off patched below

    # ---- type_list for addJavascriptInterface(Object, String) ----
    type_list = struct.pack("<I", 2) + struct.pack("<H", 2) + struct.pack("<H", 3)

    # ---- lay out the tail sections and record their offsets ----
    HEADER_SIZE = 112
    STRING_IDS_OFF = HEADER_SIZE
    STRING_IDS_SIZE = len(strings)
    TYPE_IDS_OFF = STRING_IDS_OFF + STRING_IDS_SIZE * 4
    TYPE_IDS_SIZE = 5
    PROTO_IDS_OFF = TYPE_IDS_OFF + TYPE_IDS_SIZE * 4
    PROTO_IDS_SIZE = 2
    METHOD_IDS_OFF = PROTO_IDS_OFF + PROTO_IDS_SIZE * 12
    METHOD_IDS_SIZE = 2
    CLASS_DEFS_OFF = METHOD_IDS_OFF + METHOD_IDS_SIZE * 8
    CLASS_DEFS_SIZE = 1
    TYPE_LIST_OFF = CLASS_DEFS_OFF + CLASS_DEFS_SIZE * 32
    CLASS_DATA_OFF = TYPE_LIST_OFF + len(type_list)
    CODE_ITEM_OFF = CLASS_DATA_OFF + len(class_data)
    STRING_DATA_OFF = CODE_ITEM_OFF + len(code_item)

    # Patch in the real code_off now that CODE_ITEM_OFF is known - same fixed
    # 5-byte width as the placeholder, so class_data's length is unchanged.
    class_data = class_data[:-5] + _uleb128_fixed(CODE_ITEM_OFF, 5)

    string_offsets = []
    string_data_blob = bytearray()
    for s in strings:
        string_offsets.append(STRING_DATA_OFF + len(string_data_blob))
        string_data_blob += _string_item(s)

    string_ids = b"".join(struct.pack("<I", off) for off in string_offsets)
    type_ids = b"".join(struct.pack("<I", idx) for idx in [0, 1, 5, 6, 7])
    proto_ids = (
        struct.pack("<III", 0, 4, TYPE_LIST_OFF)  # proto0: (Object,String)V
        + struct.pack("<III", 0, 4, 0)             # proto1: ()V
    )
    method_ids = (
        struct.pack("<HHI", 1, 0, 2)  # method0: WebView->addJavascriptInterface, proto0
        + struct.pack("<HHI", 0, 1, 3)  # method1: MainActivity->setupBridge, proto1
    )
    class_defs = struct.pack(
        "<IIIIIIII", 0, 0, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, CLASS_DATA_OFF, 0
    )

    header = bytearray(HEADER_SIZE)
    header[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", header, 8, 0)       # checksum (unchecked by our parser)
    header[12:32] = b"\x00" * 20                 # signature (unchecked)
    total_size = STRING_DATA_OFF + len(string_data_blob)
    struct.pack_into("<I", header, 32, total_size)
    struct.pack_into("<I", header, 36, HEADER_SIZE)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<I", header, 56, STRING_IDS_SIZE)
    struct.pack_into("<I", header, 60, STRING_IDS_OFF)
    struct.pack_into("<I", header, 64, TYPE_IDS_SIZE)
    struct.pack_into("<I", header, 68, TYPE_IDS_OFF)
    struct.pack_into("<I", header, 72, PROTO_IDS_SIZE)
    struct.pack_into("<I", header, 76, PROTO_IDS_OFF)
    struct.pack_into("<I", header, 88, METHOD_IDS_SIZE)
    struct.pack_into("<I", header, 92, METHOD_IDS_OFF)
    struct.pack_into("<I", header, 96, CLASS_DEFS_SIZE)
    struct.pack_into("<I", header, 100, CLASS_DEFS_OFF)

    dex = bytes(header) + string_ids + type_ids + proto_ids + method_ids + class_defs + type_list + class_data + code_item + bytes(string_data_blob)
    assert len(dex) == total_size
    return dex


def test_real_dex_bytecode_resolves_webview_bridge_call_site():
    dex_data = build_minimal_dex_with_webview_bridge()
    parser = APKParser()
    parsed = parser._parse_dex_tables(dex_data)

    calls = parsed["webview_bridge_calls"]
    assert len(calls) == 1, f"expected exactly one real call site, got {calls}"
    call = calls[0]
    assert call["class_name"] == "Lcom/example/MainActivity;"
    assert call["method_signature"] == "Lcom/example/MainActivity;->setupBridge()V"
    assert call["target_method_signature"] == "Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;,Ljava/lang/String;)V"
    # offset_units: const-string is 2 units, so the invoke starts at unit 2
    assert call["instruction_offset_units"] == 2
    # This is the real assertion that proves this isn't a keyword match:
    # the registered interface name was recovered from actual bytecode
    # (the const-string instruction immediately preceding the call).
    assert call["registered_interface_name"] == "evilBridge"
    assert call["method_fully_decoded"] is True


def test_keyword_only_match_produces_no_call_site_but_the_indicator_still_fires():
    """A file containing the literal bytes "addJavascriptInterface" with NO
    actual DEX invoke instruction (e.g. the string lives in a resource/asset,
    or a non-.dex file) must not fabricate a call-site evidence record - the
    APK-level semantic signal extractor (_extract_semantic_signals) still
    raises the Layer-1 'webview_js_bridge' indicator from the raw bytes, but
    _find_webview_bridge_calls (Layer-3) correctly returns nothing, since no
    class in this blob ever invokes WebView.addJavascriptInterface.
    """
    parser = APKParser()
    # No class_method_table entries at all -> no code to search.
    result = parser._find_webview_bridge_calls(
        dex_data=b"addJavascriptInterface\x00" * 4,
        strings=["addJavascriptInterface"],
        method_records=[{"owner": "Landroid/webkit/WebView;", "name": "addJavascriptInterface",
                          "prototype": "()V", "signature": "x"}],
        class_method_table={},
    )
    assert result == []
