"""
Test-only writers for binary AXML and minimal DEX, following the AOSP layouts
(node headerSize 16, attributes after the element extension, resource map).
Real aapt2 output is covered by the APKs in fixtures/.
"""

import io
import struct
import zipfile

from siorf.android_intel.axml import ANDROID_NS, FRAMEWORK_ATTRIBUTES

_IDS = {name: identifier for identifier, name in FRAMEWORK_ATTRIBUTES.items()}
NONE = 0xFFFFFFFF


class Ref(int):
    """A resource reference attribute value."""


class El:
    def __init__(self, name, attrs=None, children=(), plain=None):
        self.name = name
        self.attrs = dict(attrs or {})    # android: namespaced
        self.plain = dict(plain or {})    # un-namespaced (package, ...)
        self.children = list(children)


def _chunk(kind, header_extra, body):
    header_size = 8 + len(header_extra)
    return struct.pack("<HHI", kind, header_size, header_size + len(body)) + header_extra + body


def string_pool(values, utf8=True):
    blob, offsets = bytearray(), []

    def length8(n):
        return bytes([n]) if n < 0x80 else bytes([0x80 | (n >> 8), n & 0xFF])

    for value in values:
        offsets.append(len(blob))
        if utf8:
            raw = value.encode("utf-8")
            blob += length8(len(value)) + length8(len(raw)) + raw + b"\x00"
        else:
            raw = value.encode("utf-16-le")
            blob += struct.pack("<H", len(raw) // 2) + raw + b"\x00\x00"
    while len(blob) % 4:
        blob += b"\x00"
    start = 28 + 4 * len(values)
    extra = struct.pack("<IIIII", len(values), 0, 0x100 if utf8 else 0, start, 0)
    return _chunk(0x0001, extra, b"".join(struct.pack("<I", o) for o in offsets) + bytes(blob))


def axml(root, utf8=True, blank_attribute_names=False):
    names = []

    def collect(element):
        names.extend(n for n in element.attrs if n not in names)
        for child in element.children:
            collect(child)

    collect(root)
    pool = list(names)  # resource-mapped attribute names come first

    def index(value):
        if value not in pool:
            pool.append(value)
        return pool.index(value)

    namespace = index(ANDROID_NS)
    body = bytearray()
    node = struct.pack("<II", 1, NONE)  # line number, comment

    def attribute(ns, name, value):
        raw = NONE
        if isinstance(value, Ref):
            kind, data = 0x01, int(value)
        elif isinstance(value, bool):
            kind, data = 0x12, NONE if value else 0
        elif isinstance(value, int):
            kind, data = 0x10, value
        else:
            kind, raw = 0x03, index(value)
            data = raw
        return struct.pack("<IIIHBBI", ns, name, raw, 8, 0, kind, data)

    def emit(element):
        attrs = [attribute(namespace, names.index(n), v) for n, v in element.attrs.items()]
        attrs += [attribute(NONE, index(n), v) for n, v in element.plain.items()]
        ext = struct.pack("<IIHHHHHH", NONE, index(element.name), 20, 20, len(attrs), 0, 0, 0)
        body.extend(_chunk(0x0102, node, ext + b"".join(attrs)))
        for child in element.children:
            emit(child)
        body.extend(_chunk(0x0103, node, struct.pack("<II", NONE, index(element.name))))

    emit(root)
    resource_map = _chunk(0x0180, b"", b"".join(struct.pack("<I", _IDS[n]) for n in names))
    stored = ["" if blank_attribute_names and i < len(names) else v for i, v in enumerate(pool)]
    content = string_pool(stored, utf8) + resource_map + bytes(body)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(content)) + content


def manifest(package="com.test.app", target=34, min_sdk=24, version="2.0", application=None,
             components=(), root_children=(), **root_attrs):
    return axml(El("manifest", {"versionCode": 3, "versionName": version, **root_attrs},
                   plain={"package": package}, children=[
        El("uses-sdk", {"minSdkVersion": min_sdk, "targetSdkVersion": target}),
        *root_children,
        El("application", application, components),
    ]))


def intent(*actions, categories=()):
    return El("intent-filter", children=[El("action", {"name": a}) for a in actions]
              + [El("category", {"name": c}) for c in categories])


def apk(manifest_bytes, files=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest_bytes)
        for name, content in (files or {}).items():
            archive.writestr(name, content)
    return buffer.getvalue()


def _uleb(value):
    out = bytearray()
    while True:
        byte, value = value & 0x7F, value >> 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def dex(classes):
    """
    classes: {descriptor: (superclass, {method name: [instruction, ...]})}
    instruction: ("const4", reg, value) | ("const-string", reg, text)
                 | ("invoke", owner, name, [regs]) | ("move", reg, src)
                 | ("goto", delta) | ("packed-payload", [targets]) | ("return",)
                 | ("const16", reg, value) | ("move-result", reg) | ("return-value", reg)
                 | ("if-eqz", reg, delta) | ("throw", reg)
    A class entry may carry a third item: a list of implemented interfaces.
    """
    strings, types, methods = [], [], []

    def intern(table, value):
        if value not in table:
            table.append(value)
        return table.index(value)

    def type_id(name):
        intern(strings, name)
        return intern(types, name)

    def method_id(owner, name):
        intern(strings, name)
        return intern(methods, (type_id(owner), name))

    compiled = []
    for descriptor, (parent, members, *rest) in classes.items():
        interfaces = [type_id(name) for name in (rest[0] if rest else [])]
        entries = []
        for name, instructions in members.items():
            code = bytearray()
            for item in instructions:
                kind = item[0]
                if kind == "const4":
                    code += struct.pack("<H", ((item[2] & 0xF) << 12) | (item[1] << 8) | 0x12)
                elif kind == "const-string":
                    code += struct.pack("<HH", (item[1] << 8) | 0x1A, intern(strings, item[2]))
                elif kind == "invoke":
                    regs = list(item[3]) + [0] * (5 - len(item[3]))
                    first = ((len(item[3]) << 4 | regs[4]) << 8) | 0x6E
                    packed = regs[0] | regs[1] << 4 | regs[2] << 8 | regs[3] << 12
                    code += struct.pack("<HHH", first, method_id(item[1], item[2]), packed)
                elif kind == "move":
                    code += struct.pack("<H", (item[2] << 12) | (item[1] << 8) | 0x01)
                elif kind == "goto":
                    code += struct.pack("<H", ((item[1] & 0xFF) << 8) | 0x28)
                elif kind == "const16":
                    code += struct.pack("<Hh", (item[1] << 8) | 0x13, item[2])
                elif kind == "move-result":
                    code += struct.pack("<H", (item[1] << 8) | 0x0C)
                elif kind == "return-value":
                    code += struct.pack("<H", (item[1] << 8) | 0x0F)
                elif kind == "if-eqz":
                    code += struct.pack("<Hh", (item[1] << 8) | 0x38, item[2])
                elif kind == "throw":
                    code += struct.pack("<H", (item[1] << 8) | 0x27)
                elif kind == "packed-payload":
                    code += struct.pack("<HHi", 0x0100, len(item[1]), 0)
                    code += b"".join(struct.pack("<I", t) for t in item[1])
                else:
                    code += struct.pack("<H", 0x0E)
            entries.append((method_id(descriptor, name), bytes(code)))
        compiled.append((type_id(descriptor), type_id(parent), sorted(entries), interfaces))

    string_ids_off = 112
    type_ids_off = string_ids_off + 4 * len(strings)
    method_ids_off = type_ids_off + 4 * len(types)
    class_defs_off = method_ids_off + 8 * len(methods)
    data_off = class_defs_off + 32 * len(compiled)
    data = bytearray()

    def place(blob):
        while (data_off + len(data)) % 4:
            data.append(0)
        offset = data_off + len(data)
        data.extend(blob)
        return offset

    class_defs = bytearray()
    for class_type, parent_type, entries, interfaces in compiled:
        code_offsets = [
            (index, place(struct.pack("<HHHHII", 8, 1, 8, 0, 0, len(code) // 2) + code))
            for index, code in entries
        ]
        class_data = bytearray(_uleb(0) + _uleb(0) + _uleb(0) + _uleb(len(code_offsets)))
        previous = 0
        for index, offset in code_offsets:
            class_data += _uleb(index - previous) + _uleb(0) + _uleb(offset)
            previous = index
        interface_list = place(struct.pack(f"<I{len(interfaces)}H", len(interfaces), *interfaces)) if interfaces else 0
        class_defs += struct.pack("<8I", class_type, 0, parent_type, interface_list, NONE, 0, place(class_data), 0)

    string_offsets = [place(_uleb(len(s)) + s.encode() + b"\x00") for s in strings]
    header = bytearray(112)
    header[:8] = b"dex\n035\x00"
    struct.pack_into("<III", header, 32, data_off + len(data), 112, 0x12345678)
    struct.pack_into("<14I", header, 56,
                     len(strings), string_ids_off, len(types), type_ids_off, 0, 0, 0, 0,
                     len(methods), method_ids_off, len(compiled), class_defs_off, len(data), data_off)
    return bytes(header) + b"".join(struct.pack("<I", o) for o in string_offsets) \
        + b"".join(struct.pack("<I", strings.index(t)) for t in types) \
        + b"".join(struct.pack("<HHI", owner, 0, strings.index(name)) for owner, name in methods) \
        + bytes(class_defs) + bytes(data)
