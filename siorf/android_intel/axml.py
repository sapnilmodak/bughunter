"""
Decoder for Android binary XML (compiled AndroidManifest.xml and res/xml/*).

Layout follows AOSP ResourceTypes.h. Two details matter for correctness:

* A node chunk's headerSize is 16; the element extension (namespace, name,
  attributeStart, ...) begins *after* that header.
* The framework identifies attributes by resource id (the 0x0180 resource map),
  not by their string name. Obfuscated manifests blank or rename the strings, so
  the id wins whenever it is known.

Pure parsing of untrusted bytes: every offset is bounds-checked, and element
count and depth are capped. Malformed input raises AXMLError; it is never
silently turned into an empty document.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional

ANDROID_NS = "http://schemas.android.com/apk/res/android"

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DYNAMIC_REFERENCE = 0x07
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

NO_INDEX = 0xFFFFFFFF
MAX_STRINGS = 1_000_000
MAX_ELEMENTS = 200_000
MAX_DEPTH = 256

# Framework attribute resource ids, from AOSP core/res/res/values/public-final.xml.
FRAMEWORK_ATTRIBUTES: Dict[int, str] = {
    0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
    0x01010008: "writePermission", 0x01010009: "protectionLevel",
    0x0101000A: "permissionGroup", 0x0101000B: "sharedUserId", 0x0101000E: "enabled",
    0x0101000F: "debuggable", 0x01010010: "exported", 0x01010011: "process",
    0x01010012: "taskAffinity", 0x01010018: "authorities", 0x0101001B: "grantUriPermissions",
    0x0101001C: "priority", 0x0101001D: "launchMode", 0x01010026: "mimeType",
    0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port", 0x0101002A: "path",
    0x0101002B: "pathPrefix", 0x0101002C: "pathPattern", 0x01010202: "targetActivity",
    0x0101020C: "minSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010272: "testOnly",
    0x01010280: "allowBackup", 0x010103A9: "isolatedProcess", 0x010103C7: "permissionFlags",
    0x010104EB: "fullBackupContent", 0x010104EC: "usesCleartextTraffic",
    0x010104EE: "autoVerify", 0x01010527: "networkSecurityConfig",
    0x01010572: "compileSdkVersion", 0x01010576: "versionCodeMajor",
    0x01010599: "foregroundServiceType", 0x0101061E: "pathSuffix",
    0x01010620: "pathAdvancedPattern", 0x0101063E: "dataExtractionRules",
}


class AXMLError(ValueError):
    """The input is not decodable Android binary XML."""


@dataclass(frozen=True)
class Attribute:
    name: str
    namespace: Optional[str]
    resource_id: Optional[int]
    value_type: int
    data: int
    string: Optional[str]

    @property
    def is_reference(self) -> bool:
        return self.value_type in (TYPE_REFERENCE, TYPE_DYNAMIC_REFERENCE)

    @property
    def raw(self) -> str:
        """Human-readable value exactly as the compiled manifest states it."""
        if self.value_type == TYPE_STRING:
            return self.string or ""
        if self.is_reference:
            return f"@0x{self.data:08x}"
        if self.value_type == TYPE_ATTRIBUTE:
            return f"?0x{self.data:08x}"
        if self.value_type == TYPE_INT_BOOLEAN:
            return "true" if self.data else "false"
        if self.value_type == TYPE_INT_HEX:
            return f"0x{self.data:x}"
        if self.value_type == TYPE_INT_DEC:
            return str(self.data - (1 << 32) if self.data & 0x80000000 else self.data)
        if self.value_type == TYPE_NULL:
            return ""
        return self.string if self.string is not None else f"0x{self.data:x}"


@dataclass
class Element:
    name: str
    line: int
    attributes: List[Attribute] = field(default_factory=list)
    children: List["Element"] = field(default_factory=list)
    text: str = ""

    def attr(self, name: str, android: bool = True) -> Optional[Attribute]:
        """Look up android:<name> (default) or an un-namespaced attribute."""
        for attribute in self.attributes:
            if attribute.name != name:
                continue
            if android == (attribute.namespace == ANDROID_NS):
                return attribute
        return None

    def findall(self, name: str) -> List["Element"]:
        return [child for child in self.children if child.name == name]


def read_chunk_header(data: bytes, offset: int, limit: int) -> "tuple[int, int, int]":
    if offset + 8 > limit:
        raise AXMLError(f"Truncated chunk header at offset {offset}")
    chunk_type, header_size, size = struct.unpack_from("<HHI", data, offset)
    if header_size < 8 or size < header_size or offset + size > limit:
        raise AXMLError(f"Invalid chunk at offset {offset} (type=0x{chunk_type:04x}, size={size})")
    return chunk_type, header_size, size


class StringPool:
    """Lazy, index-preserving view of a ResStringPool chunk."""

    def __init__(self, data: bytes, offset: int) -> None:
        chunk_type, header_size, size = read_chunk_header(data, offset, len(data))
        if chunk_type != RES_STRING_POOL or header_size < 28:
            raise AXMLError(f"Expected a string pool at offset {offset}")
        count, _, flags, strings_start, _ = struct.unpack_from("<IIIII", data, offset + 8)
        if count > MAX_STRINGS or header_size + count * 4 > size or strings_start > size:
            raise AXMLError(f"String pool at offset {offset} declares impossible sizes")
        self._data = data
        self._utf8 = bool(flags & 0x100)
        self._offsets_at = offset + header_size
        self._strings_at = offset + strings_start
        self._end = offset + size
        self._cache: Dict[int, Optional[str]] = {}
        self.count = count

    def get(self, index: int) -> Optional[str]:
        if index == NO_INDEX or not 0 <= index < self.count:
            return None
        if index not in self._cache:
            self._cache[index] = self._decode(index)
        return self._cache[index]

    def _decode(self, index: int) -> Optional[str]:
        data = self._data
        position = self._strings_at + struct.unpack_from("<I", data, self._offsets_at + index * 4)[0]
        try:
            if self._utf8:
                _, position = self._length8(position)  # UTF-16 length, unused
                length, position = self._length8(position)
                end = position + length
                if end > self._end:
                    return None
                return data[position:end].decode("utf-8", errors="replace")
            length, position = self._length16(position)
            end = position + length * 2
            if end > self._end:
                return None
            return data[position:end].decode("utf-16-le", errors="replace")
        except (IndexError, struct.error):
            return None

    def _length8(self, position: int) -> "tuple[int, int]":
        if position >= self._end:
            raise IndexError(position)
        first = self._data[position]
        if first & 0x80:
            return ((first & 0x7F) << 8) | self._data[position + 1], position + 2
        return first, position + 1

    def _length16(self, position: int) -> "tuple[int, int]":
        if position + 2 > self._end:
            raise IndexError(position)
        first = struct.unpack_from("<H", self._data, position)[0]
        if first & 0x8000:
            second = struct.unpack_from("<H", self._data, position + 2)[0]
            return ((first & 0x7FFF) << 16) | second, position + 4
        return first, position + 2


def parse_axml(data: bytes) -> Element:
    """Decode a compiled XML document and return its root element."""
    if len(data) < 8:
        raise AXMLError("Input too short to be Android binary XML")
    if data.lstrip()[:1] == b"<":
        raise AXMLError("Plain-text XML, not compiled Android binary XML")
    _, header_size, declared = struct.unpack_from("<HHI", data, 0)
    # The platform does not check the file chunk type; some packers corrupt it.
    if header_size != 8 or declared < 8:
        raise AXMLError("Not an Android binary XML document")
    limit = min(declared, len(data))

    pool: Optional[StringPool] = None
    resource_map: List[int] = []
    root: Optional[Element] = None
    stack: List[Element] = []
    elements = 0
    cursor = header_size

    while cursor + 8 <= limit:
        chunk_type, chunk_header, size = read_chunk_header(data, cursor, limit)
        if chunk_type == RES_STRING_POOL and pool is None:
            pool = StringPool(data, cursor)
        elif chunk_type == RES_XML_RESOURCE_MAP:
            count = (size - chunk_header) // 4
            resource_map = list(struct.unpack_from(f"<{count}I", data, cursor + chunk_header))
        elif chunk_type == RES_XML_START_ELEMENT:
            if pool is None:
                raise AXMLError("Element found before the string pool")
            elements += 1
            if elements > MAX_ELEMENTS or len(stack) >= MAX_DEPTH:
                raise AXMLError("XML document exceeds element or depth limits")
            element = _read_element(data, cursor, chunk_header, size, pool, resource_map)
            if stack:
                stack[-1].children.append(element)
            elif root is None:
                root = element
            else:
                raise AXMLError("XML document has more than one root element")
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT:
            if not stack:
                raise AXMLError("Unbalanced end element")
            stack.pop()
        elif chunk_type == RES_XML_CDATA and stack and pool is not None:
            if chunk_header + 4 <= size:
                index = struct.unpack_from("<I", data, cursor + chunk_header)[0]
                stack[-1].text += pool.get(index) or ""
        cursor += size

    if root is None:
        raise AXMLError("No XML elements found")
    if stack:
        raise AXMLError("XML document ends inside an open element (truncated)")
    return root


def _read_element(
    data: bytes, offset: int, header_size: int, size: int,
    pool: StringPool, resource_map: List[int],
) -> Element:
    ext = offset + header_size
    end = offset + size
    if header_size < 16 or ext + 20 > end:
        raise AXMLError(f"Truncated start element at offset {offset}")
    line = struct.unpack_from("<I", data, offset + 8)[0]
    _, name_index, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, ext)
    name = pool.get(name_index)
    if not name:
        raise AXMLError(f"Element without a name at offset {offset}")
    if attr_count and (attr_size < 20 or ext + attr_start + attr_count * attr_size > end):
        raise AXMLError(f"Attribute table of <{name}> is out of bounds")

    element = Element(name=name, line=line)
    for index in range(attr_count):
        at = ext + attr_start + index * attr_size
        ns_index, attr_name_index, raw_index, _, _, value_type, value = struct.unpack_from(
            "<IIIHBBI", data, at
        )
        resource_id = resource_map[attr_name_index] if attr_name_index < len(resource_map) else None
        namespace = pool.get(ns_index)
        attr_name = pool.get(attr_name_index) or ""
        if resource_id in FRAMEWORK_ATTRIBUTES:
            attr_name, namespace = FRAMEWORK_ATTRIBUTES[resource_id], ANDROID_NS
        elif namespace == ANDROID_NS and not resource_id:
            # The framework resolves android: attributes by id only, so an
            # id-less one is ignored on device. Keep it, but out of the way.
            namespace = "ignored:" + ANDROID_NS
        if value_type == TYPE_STRING:
            string = pool.get(value)
        else:
            string = pool.get(raw_index)
        element.attributes.append(
            Attribute(attr_name, namespace, resource_id, value_type, value, string)
        )
    return element
